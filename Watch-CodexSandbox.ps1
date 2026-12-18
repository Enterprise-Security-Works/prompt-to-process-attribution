#requires -Version 5.1
<#
.SYNOPSIS
Standard-user Codex lab observer. Uses local intrinsic WMI notifications for
MXC, elevated runners and direct Codex shells (unelevated). Run once before a fresh invocation.
.DESCRIPTION
No elevation, ACL changes, debugging privilege, or persistence. Retains only two environment labels. Checks the parent command line locally. Exports metadata to the existing localhost
OTLP logs receiver unless -LocalOnly. -Intrinsic is accepted for compatibility.
#>
[CmdletBinding()]
param(
    [ValidateRange(0,86400)][int]$DurationSeconds=0,
    [string]$OutFile,
    [switch]$Intrinsic,
    [ValidateRange(0,5000)][int]$DirectPollMs=0,
    [string]$ApplicationId,
    [string]$ExpectedUser,
    [switch]$LocalOnly,
    [switch]$SendTest,
    [string]$EnvironmentName,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
if ($DirectPollMs -gt 0 -and $DirectPollMs -lt 100) { throw 'Use zero or 100-5000 ms for DirectPollMs.' }
if (!$SelfTest -and ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8 -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64')) {
    throw 'Use native 64-bit PowerShell on x64 Windows.'
}
if (-not ('CodexSandboxLabV5.Reader' -as [type])) {
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.IO;
namespace CodexSandboxLabV5 {
 // A minimal OTLP ExportLogsServiceRequest encoder. Single record, string attributes.
 public static class Logs {
    static void Var(Stream s, int v) {
        while(v>=128) {s.WriteByte((byte)((v&127)|128)); v>>=7;}
        s.WriteByte((byte)v);
    }
    static void Field(Stream s,int n,byte[] data) {
        Var(s,n*8+2); Var(s,data.Length); s.Write(data,0,data.Length);
    }
    static byte[] Wrap(int n,byte[] data) {
        using(var s=new MemoryStream()){Field(s,n,data);return s.ToArray();}
    }
    static byte[] Text(string v){return Encoding.UTF8.GetBytes(v);}
    static void Attr(Stream s,int number,string key,string v) {
        if(String.IsNullOrEmpty(v)) return;
        using(var kv=new MemoryStream()){
            Field(kv,1,Text(key));Field(kv,2,Wrap(1,Text(v)));Field(s,number,kv.ToArray());
        }
    }
    public static byte[] Encode(long utcTicks,string host,string instance,string name,string appId,string environmentName,System.Collections.IDictionary fields) {
        long ns=checked((utcTicks-621355968000000000L)*100L);
        using(var res=new MemoryStream())
        using(var record=new MemoryStream())
        using(var scope=new MemoryStream())
        using(var resourceLogs=new MemoryStream()){
            Attr(res,1,"service.name","codex_sandbox_watcher");
            Attr(res,1,"service.instance.id",instance);
            Attr(res,1,"host.name",host);
            Attr(res,1,"microsoft.applicationId",appId);
            Attr(res,1,"env",environmentName);
            Attr(res,1,"os.type","windows");
            Attr(res,1,"deployment.environment.name",environmentName);
            byte[] stamp=BitConverter.GetBytes(ns);
            record.WriteByte(9);record.Write(stamp,0,8);
            record.WriteByte(16);record.WriteByte(9);
            Field(record,3,Text("INFO"));
            Field(record,5,Wrap(1,Text(name)));
            Attr(record,6,"event.name",name);
            Attr(record,6,"host.name",host);
            foreach(System.Collections.DictionaryEntry e in fields)
                Attr(record,6,(string)e.Key,Convert.ToString(e.Value,System.Globalization.CultureInfo.InvariantCulture));
            record.WriteByte(73);record.Write(stamp,0,8);
            Field(scope,1,Wrap(1,Text("codex.sandbox.watcher")));
            Field(scope,2,record.ToArray());
            Field(resourceLogs,1,res.ToArray());Field(resourceLogs,2,scope.ToArray());
            return Wrap(1,resourceLogs.ToArray());
        }
    }
 }
 public sealed class Result {
    public string Created, Call, Thread, Status, ProcessStartKey, KeyStatus;
 }
 public static class Reader {
    [StructLayout(LayoutKind.Sequential)]
    struct BasicInfo { public IntPtr Reserved, Peb, A, B, Pid, Parent; }
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint rights, bool inherit, int id);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetProcessTimes(IntPtr h, out long born, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool IsWow64Process(IntPtr h, out bool wow);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder path, ref int length);
    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr h, int type, out BasicInfo info, int size, out int used);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr address, [Out] byte[] bytes, UIntPtr count, out UIntPtr got);
    // ProcessTelemetryIdInformation is a native, version-dependent information class.
    [DllImport("ntdll.dll", EntryPoint="NtQueryInformationProcess", ExactSpelling=true)]
    static extern int QueryTelemetry(IntPtr h, int type, [Out] byte[] buffer, int size, out int used);
    static void ParseKey(byte[] b, int used, int pid, long born, Result result) {
        if (used < 24 || used > b.Length || BitConverter.ToUInt32(b,0)<24 ||
            BitConverter.ToUInt32(b,0)>used || BitConverter.ToInt32(b,4)!=pid ||
            BitConverter.ToInt64(b,16)!=born) {
            result.KeyStatus="UnexpectedHeaderOrIdentity"; return;
        }
        ulong key=BitConverter.ToUInt64(b,8);
        if (key==0) { result.KeyStatus="ZeroKey"; return; }
        result.ProcessStartKey=key.ToString(System.Globalization.CultureInfo.InvariantCulture);
        result.KeyStatus="Captured";
    }
    static void GetKey(IntPtr h, int pid, long born, Result result) {
        // Same handle as the MXC check. Do not retain any variable-length metadata.
        byte[] buffer=new byte[262144];
        try {
            int used;
            int status=QueryTelemetry(h,64,buffer,buffer.Length,out used);
            if (status!=0) { result.KeyStatus="NTSTATUS 0x"+status.ToString("X8"); return; }
            ParseKey(buffer,used,pid,born,result);
        } catch (Exception e) { result.KeyStatus=e.GetType().Name; }
        finally { Array.Clear(buffer,0,buffer.Length); }
    }
    static bool TestKey() {
        byte[] b=new byte[96];
        BitConverter.GetBytes(96).CopyTo(b,0);
        BitConverter.GetBytes(123).CopyTo(b,4);
        BitConverter.GetBytes(ulong.MaxValue).CopyTo(b,8);
        BitConverter.GetBytes(456L).CopyTo(b,16);
        Result ok=new Result(), bad=new Result(), stale=new Result();
        ParseKey(b,96,123,456,ok);
        ParseKey(b,12,123,456,bad);
        ParseKey(b,96,123,457,stale);
        return ok.ProcessStartKey=="18446744073709551615" && bad.ProcessStartKey==null && stale.ProcessStartKey==null;
    }
    static byte[] Read(IntPtr h, long address, int count) {
        if (address < 65536 || count <= 0) throw new InvalidDataException("Invalid process parameters");
        byte[] b = new byte[count]; UIntPtr got;
        if (!ReadProcessMemory(h,new IntPtr(address),b,(UIntPtr)(uint)count,out got))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (got.ToUInt64() != (ulong)count) throw new InvalidDataException("Short read");
        return b;
    }
    public static bool IsMxc(string cmd) {
        return Regex.IsMatch(cmd, @"^\s*(?:""[^""]+""|[^\s""]+)\s+--__codex-windows-mxc(?:\s|$)");
    }
    // Parse only allowlisted keys, even when a UTF-16 entry spans page boundaries.
    sealed class Fields {
        readonly char[] entry = new char[1024];
        int length;
        public readonly Result Value = new Result();
        public bool Feed(byte[] b) {
            for (int i=0; i<b.Length; i+=2) {
                char c = (char)(b[i] | (b[i+1]<<8));
                if (c != 0) {
                    if (length < entry.Length) entry[length] = c;
                    length++; continue;
                }
                if (length == 0) return true;
                if (length <= entry.Length) {
                    Take("CODEX_TOOL_CALL_ID=",ref Value.Call);
                    Take("CODEX_THREAD_ID=",ref Value.Thread);
                }
                Clear();
                if (Value.Call != null && Value.Thread != null) return true;
            }
            return false;
        }
        void Take(string key, ref string dest) {
            if (length <= key.Length || length > key.Length+256) return;
            for (int j=0;j<key.Length;j++) if (Char.ToUpperInvariant(entry[j])!=key[j]) return;
            string v = new string(entry,key.Length,length-key.Length);
            if (Regex.IsMatch(v,@"\A[A-Za-z0-9._:/-]+\z")) dest=v;
        }
        public void Clear() { Array.Clear(entry,0,entry.Length); length=0; }
    }
    static void CheckLifetime(long born,long expectedCreation,uint code) {
        if(expectedCreation>0 && Math.Abs(born-expectedCreation)>=10000)
            throw new InvalidDataException("Creation time mismatch, delta ticks="+(born-expectedCreation));
        if(code!=259U) throw new EndOfStreamException("Process already exited");
    }
    public static bool Test() {
        CheckLifetime(100005,100000,259);
        try { CheckLifetime(100005,100000,0); return false; } catch(EndOfStreamException) {}
        try { CheckLifetime(120000,100000,259); return false; } catch(InvalidDataException) {}

        Fields f=new Fields();
        byte[] b=Encoding.Unicode.GetBytes("OTHER=ignored\0codex_thread_id=test-1\0CODEX_TOOL_CALL_ID=exec-2\0\0");
        foreach(byte[] part in new byte[][] { Sub(b,0,40),Sub(b,40,b.Length-40) }) f.Feed(part);
        return TestKey() && f.Value.Call=="exec-2" && f.Value.Thread=="test-1"
          && IsMxc("\"C:\\Folder Name\\codex.exe\" --__codex-windows-mxc C:\\lab")
          && !IsMxc("codex.exe exec --__codex-windows-mxc")
          && !IsMxc("codex.exe --__codex-windows-mxc-other");
    }
    static byte[] Sub(byte[] b,int offset,int size) {
        byte[] dest=new byte[size]; Array.Copy(b,offset,dest,0,size); return dest;
    }
    static void CheckImage(string image,int runnerPid) {
        if (runnerPid == 0 && String.Equals(image,"codex.exe",StringComparison.OrdinalIgnoreCase)) return;
        if (runnerPid > 0 && Regex.IsMatch(image,@"\A(powershell|pwsh|cmd|bash|sh)\.exe\z",RegexOptions.IgnoreCase)) return;
        throw new InvalidDataException("Unexpected launch image");
    }
    public static Result Check(int pid,long expectedCreation,string image,int runnerPid, string[] stage) {
        CheckImage(image,runnerPid);
        stage[0]="OpenProcess";
        // QUERY_LIMITED_INFORMATION | VM_READ. No write, debug or injection rights.
        IntPtr h=OpenProcess(0x1010,false,pid);
        if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            stage[0]="VerifyInstance";
            long born,exit,k,u;
            if(!GetProcessTimes(h,out born,out exit,out k,out u)) throw new Win32Exception(Marshal.GetLastWin32Error());
            // GetProcessTimes does not define exit time for a running process.
            uint code;
            if(!GetExitCodeProcess(h,out code)) throw new Win32Exception(Marshal.GetLastWin32Error());
            CheckLifetime(born,expectedCreation,code);
            int n=32768; StringBuilder path=new StringBuilder(n);
            if(!QueryFullProcessImageName(h,0,path,ref n)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if(!String.Equals(Path.GetFileName(path.ToString()),image,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Image changed");
            bool wow;
            if(!IsWow64Process(h,out wow)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if(wow) throw new NotSupportedException("32-bit Codex is unsupported");
            stage[0]="QueryProcess";
            BasicInfo info; int used;
            int status=NtQueryInformationProcess(h,0,out info,Marshal.SizeOf(typeof(BasicInfo)),out used);
            if(status!=0) throw new InvalidOperationException("Process query NTSTATUS 0x"+status.ToString("X8"));
            if (runnerPid>0 && info.Parent.ToInt64()!=runnerPid) throw new InvalidDataException("Parent changed");
            stage[0]="ReadParameters";
            // Native x64 only. These Windows internal layouts may change.
            long pp=BitConverter.ToInt64(Read(h,info.Peb.ToInt64()+0x20,8),0);
            byte[] parameters=Read(h,pp+0x70,24);
            if(runnerPid==0) {
                stage[0]="CheckMxc";
                int size=BitConverter.ToUInt16(parameters,0);
                if(size==0 || size%2!=0) throw new InvalidDataException("Command line unavailable");
                string cmd=Encoding.Unicode.GetString(Read(h,BitConverter.ToInt64(parameters,8),size));
                if(!IsMxc(cmd)) return null;
            }
            stage[0]="ReadEnvironment";
            long addr=BitConverter.ToInt64(parameters,16);
            Fields f=new Fields();
            try {
                for(int left=1048576;left>0;) {
                    int take=Math.Min(left,4096-(int)(addr & 4095));
                    if((take&1)!=0) throw new InvalidDataException("Unaligned environment");
                    byte[] page=Read(h,addr,take);
                    bool done;
                    try { done=f.Feed(page); } finally { Array.Clear(page,0,page.Length); }
                    if(done) {
                        f.Value.Status=(f.Value.Call!=null && f.Value.Thread!=null) ? "Captured" : "MissingId";
                        GetKey(h,pid,born,f.Value);
                        f.Value.Created=DateTime.FromFileTimeUtc(born).ToString("o");
                        stage[0]="EnvironmentRead";
                        return f.Value;
                    }
                    left-=take; addr+=take;
                }
                throw new InvalidDataException("Environment exceeds 1 MiB scan limit");
            } finally { f.Clear(); }
        } finally { CloseHandle(h); }
    }
 }
}
'@
}
if ($SelfTest) {
    if (![CodexSandboxLabV5.Reader]::Test()) { throw 'Parser test failed.' }
    Write-Output 'PASS: compiled reader, lifetime checks, MXC command filter and synthetic environment and process key parsers. No live process inspected.'
    return
}
# Only take the routing ID and environment label. Never copy arbitrary variables.
$labEnvironment = $EnvironmentName
foreach ($entry in ($env:OTEL_RESOURCE_ATTRIBUTES -split ',')) {
    $parts = $entry -split '=', 2
    if ($parts.Count -ne 2) { continue }
    $key = $parts[0].Trim()
    if (!$ApplicationId -and $key -ceq 'microsoft.applicationId') { $ApplicationId = $parts[1].Trim() }
    if (!$EnvironmentName -and $key -ceq 'env' -and $parts[1].Trim()) { $labEnvironment = [Uri]::UnescapeDataString($parts[1].Trim()) }
}
if ($ApplicationId) {
    $appGuid = [guid]::Empty
    if (![guid]::TryParse($ApplicationId, [ref]$appGuid) -or $appGuid -eq [guid]::Empty) {
        throw 'Expected a GUID for microsoft.applicationId. Supply -ApplicationId with the Codex routing ID.'
    }
    $ApplicationId = $appGuid.ToString()
    Write-Verbose 'Using configured OTLP application ID.'
} elseif (!$LocalOnly) {
    Write-Warning 'No microsoft.applicationId supplied. If your DCR routes by application ID, set -ApplicationId or OTEL_RESOURCE_ATTRIBUTES.'
}
$instance = [guid]::NewGuid().ToString()
function Send-SandboxLog {
    param([string]$EventName,[datetime]$When,[hashtable]$Fields)
    $payload = [CodexSandboxLabV5.Logs]::Encode($When.ToUniversalTime().Ticks,$env:COMPUTERNAME,$instance,$EventName,$ApplicationId,$labEnvironment,$Fields)
    $request = [System.Net.HttpWebRequest]::Create('http://127.0.0.1:4320/v1/logs')
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Method = 'POST'
    $request.ContentType = 'application/x-protobuf'
    $request.Timeout = 3000
    $request.ReadWriteTimeout = 3000
    $request.ContentLength = $payload.Length
    $response = $null
    try {
        $stream = $request.GetRequestStream()
        try { $stream.Write($payload,0,$payload.Length) } finally { $stream.Dispose() }
        $response = $request.GetResponse()
        if ([int]$response.StatusCode -ne 200) { throw "Unexpected HTTP $([int]$response.StatusCode)" }
        $body = $response.GetResponseStream()
        # A normal binary ExportLogsServiceResponse is empty. Flag any partial success.
        if ($body.ReadByte() -ne -1) { throw 'Nonempty OTLP response (possible partial success). Check receiver logs and Sentinel.' }
        Write-Verbose "HTTP 200 from local OTLP receiver for $EventName"
    } finally {
        if ($response) { $response.Dispose() }
        $request.Abort()
    }
}
if ($SendTest -and $LocalOnly) { throw "Choose -SendTest or -LocalOnly." }
if ($SendTest) {
    Send-SandboxLog 'codex.sandbox.test' ([DateTime]::UtcNow) @{ 'watcher.test'='true' }
    Write-Output "Local receiver returned HTTP 200. Check Sentinel for codex.sandbox.test, instance $instance."
    return
}
$logPath = $null
if ($OutFile) {
    $logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    [IO.File]::AppendAllText($logPath,'',[Text.UTF8Encoding]::new($false))
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This experiment requires a non-elevated terminal. Open a regular PowerShell window.'
}
$observer = $identity.Name
if ($ExpectedUser -and ($observer -ne $ExpectedUser) -and (($observer -split '\\')[-1] -ne $ExpectedUser)) {
    throw "Expected $ExpectedUser but this terminal is running as $observer."
}
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$runnerPattern = '^codex-command-runner(?:-[0-9][a-zA-Z0-9._-]*)?\.exe$'
$shellPattern = '^(powershell|pwsh|cmd|bash|sh)\.exe$'
$properties = 'Name','ProcessId','ParentProcessId','SessionId','CreationDate'
function Get-LabProcess([string]$filter) {
    Get-CimInstance -ClassName Win32_Process -Property $properties -Filter $filter -Verbose:$false -ErrorAction Stop
}
function Get-LabBorn($item) {
    if ($item.CreationDate -is [datetime]) { return $item.CreationDate.ToUniversalTime().ToFileTimeUtc() }
    return [long]0
}
function Write-Observation {
    param($item,$mode,$status,$stage,$code,$result,$received)
    $observed=[datetime]::UtcNow
    $born=Get-LabBorn $item
    $created=$null
    $captureMs=$null
    $delayMs=$null
    if ($result.Created) { $created=$result.Created; $born=[datetime]::Parse($created).ToUniversalTime().ToFileTimeUtc() }
    if ($born) {
        if (!$created) { $created=[datetime]::FromFileTimeUtc($born).ToString('o') }
        $captureMs=[math]::Round(($observed.ToFileTimeUtc()-$born)/10000.0,2)
        $delayMs=[math]::Round(($received.ToFileTimeUtc()-$born)/10000.0,2)
    }
    $row=[pscustomobject][ordered]@{
        Sandbox=$mode
        Image=$item.Name
        ProcessId=$item.ProcessId
        ParentProcessId=$item.ParentProcessId
        Trigger=$(if ($DirectPollMs -and $mode -in 'unelevated','direct') { 'DirectShellScan' } else { '__InstanceCreationEvent' })
        HostName=$env:COMPUTERNAME
        Observer=$observer
        ElevatedToken=$false
        Status=$status
        Stage=$stage
        Win32Error=$code
        ProcessStartKey=$result.ProcessStartKey
        ProcessStartKeyStatus=$result.KeyStatus
        ProcessCreationTimeUtc=$created
        ObservedUtc=$observed.ToString('o')
        DetectionDelayMs=$delayMs
        CaptureDelayMs=$captureMs
        CODEX_TOOL_CALL_ID=$result.Call
        CODEX_THREAD_ID=$result.Thread
    }
    if ($logPath) {
        [IO.File]::AppendAllText($logPath,(($row | ConvertTo-Json -Compress)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
    }
    $row
    if ($LocalOnly) { return }
    # Use one process event across backends. Omit local observer identity.
    $event='codex.sandbox.diagnostic'
    if ($status -eq 'Captured') { $event="codex.sandbox.process" }
    $fields=@{
        'sandbox.backend'=$mode; 'sandbox.image'=$item.Name; 'sandbox.stage'=$stage
        'sandbox.win32_error'=$code; 'sandbox.observer_elevated'='false'
        'call_id'=$row.CODEX_TOOL_CALL_ID; 'conversation.id'=$row.CODEX_THREAD_ID
        'sandbox.process_start_key'=$row.ProcessStartKey; 'sandbox.pid'=$row.ProcessId
        'sandbox.parent_pid'=$row.ParentProcessId; 'sandbox.key_status'=$row.ProcessStartKeyStatus
        'sandbox.capture_status'=$row.Status
        'sandbox.created_utc'=$row.ProcessCreationTimeUtc; 'sandbox.trigger'=$row.Trigger
        'sandbox.capture_delay_ms'=$captureMs
        'sandbox.detection_delay_ms'=$delayMs
    }
    try { Send-SandboxLog $event $observed $fields }
    catch { Write-Warning "Local OTLP delivery unconfirmed. $($_.Exception.GetBaseException().Message)" }
}
function Read-Launch($item,$mode,$when) {
    $runnerId=0
    if ($mode -in 'elevated','unelevated','direct') { $runnerId=[int]$item.ParentProcessId }
    $stamp=Get-LabBorn $item
    [string[]]$steps=@('OpenProcess')
    $result=$null
    $code=$null
    try {
        $result=[CodexSandboxLabV5.Reader]::Check([int]$item.ProcessId,$stamp,[string]$item.Name,$runnerId,$steps)
        if ($null -eq $result) { return }
        $status=$result.Status
    } catch {
        $ex=$_.Exception.GetBaseException()
        $stage=$steps[0]
        $status='ReadFailed'
        if ($ex -is [ComponentModel.Win32Exception]) {
            $code=$ex.NativeErrorCode
            if ($code -eq 5) { $status='AccessDenied' }
            elseif ($code -eq 87 -and $stage -eq 'OpenProcess') { $status='ProcessUnavailable' }
        }
        if ($ex -is [IO.EndOfStreamException]) { $status='ProcessExited' }
        if ($ex -is [IO.InvalidDataException] -and $ex.Message.StartsWith('Creation time mismatch')) {
            $steps[0]='VerifyCreationTime'
        }
        if ($ex -is [NotSupportedException]) { $status='UnsupportedArchitecture' }
        if ($ex -is [IO.InvalidDataException] -and $stage -eq 'VerifyInstance') { $status='InstanceChanged' }
        if ($mode -eq 'mxc') { $mode='codex-candidate' }
        Write-Verbose "$stage PID $($item.ProcessId) returned $($ex.Message)"
    }
    Write-Observation $item $mode $status $steps[0] $code $result $when
}
function Start-RunnerCheck($runner) {
    $id=[int]$runner.ProcessId
    $stamp=Get-LabBorn $runner
    $parentId=[int]$runner.ParentProcessId
    Write-Verbose "Runner PID $id detected. Confirming Codex parent and direct child."
    $shells=@()
    $stage='VerifyCodexParent'
    try {
        $parent=Get-LabProcess "ProcessId=$parentId AND SessionId=$session AND Name='codex.exe'"
        if (!$parent -or ($stamp -and (Get-LabBorn $parent) -gt $stamp)) {
            Write-Observation $runner elevated ParentUnconfirmed $stage $null $null ([datetime]::UtcNow)
            return
        }
        $stage='DiscoverChild'
        $state='NoChildObserved'
        # Bound retries to this runner. A child may start after the WMI snapshot.
        for ($i=0;$i -lt 12;$i++) {
            $items=@(Get-LabProcess "SessionId=$session AND (ProcessId=$id OR ParentProcessId=$id)")
            $active=$items | Where-Object { $_.ProcessId -eq $id -and $_.ParentProcessId -eq $parentId -and $_.Name -eq $runner.Name }
            if (!$active -or ($stamp -and (Get-LabBorn $active) -ne $stamp)) { $state='RunnerUnavailable'; break }
            $children=@($items | Where-Object { $_.ParentProcessId -eq $id })
            if ($children.Count) { $state='NoSupportedShell' }
            $shells=@($children | Where-Object {
                $childBorn=Get-LabBorn $_
                $_.Name -match $shellPattern -and (!$childBorn -or !$stamp -or $childBorn -ge $stamp)
            })
            if ($shells.Count) { break }
            if ($i -lt 11) { Start-Sleep -Milliseconds 100 }
        }
    } catch {
        Write-Warning "CIM metadata lookup failed. $($_.Exception.GetBaseException().Message)"
        Write-Observation $runner elevated MetadataUnavailable $stage $null $null ([datetime]::UtcNow)
        return
    }
    if ($state -eq 'RunnerUnavailable' -or !$shells.Count) {
        Write-Observation $runner elevated $state $stage $null $null ([datetime]::UtcNow)
        return
    }
    foreach ($child in $shells) { Read-Launch $child elevated ([datetime]::UtcNow) }
}
# Do not export the parent command line. The explicit switch is configuration
# evidence only. A config-file-only launch remains "direct" until verified.
function Get-DirectMode([string]$line) {
    if ([string]::IsNullOrWhiteSpace($line)) { return }
    if ([CodexSandboxLabV5.Reader]::IsMxc($line)) { return }
    if ($line -match '(?:^|\s)--run-as-windows-sandbox(?:\s|$)') { return }
    if ($line -match '(?:^|\s)(?:-c|--config)(?:\s+|=)"?windows\.sandbox="?(?:unelevated)"{0,2}(?:\s|$)') {
        return 'unelevated'
    }
    return 'direct'
}
function Read-DirectShell($item, $received=[datetime]::UtcNow) {
    $parentId=[int]$item.ParentProcessId
    $stamp=Get-LabBorn $item
    if ($parentId -le 0 -or !$stamp) { return }
    try {
        $filter="ProcessId=$parentId AND SessionId=$session AND Name='codex.exe'"
        $parent=Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,CreationDate,CommandLine,SessionId -Filter $filter -Verbose:$false -ErrorAction Stop
    } catch {
        Write-Verbose "Could not check shell parent PID $parentId."
        return
    }
    if (!$parent -or $parent.Name -ne 'codex.exe' -or $parent.ProcessId -ne $parentId -or $parent.SessionId -ne $session) { return }
    $born=Get-LabBorn $parent
    if (!$born -or $born -gt $stamp) { return }
    if ([string]::IsNullOrWhiteSpace($parent.CommandLine)) {
        Write-Observation $item direct ParentUnconfirmed VerifyCodexParent $null $null $received
        return
    }
    $mode=Get-DirectMode $parent.CommandLine
    if ($mode) { Read-Launch $item $mode $received }
}
$source='CodexSandbox-'+[guid]::NewGuid().ToString('N')
$query="SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND (TargetInstance.Name='codex.exe' OR TargetInstance.Name LIKE 'codex-command-runner%.exe' OR TargetInstance.Name='powershell.exe' OR TargetInstance.Name='pwsh.exe' OR TargetInstance.Name='cmd.exe' OR TargetInstance.Name='bash.exe' OR TargetInstance.Name='sh.exe')"
# Optional targeted scan. Snapshot process metadata only, never shell command lines.
# Recheck each candidate's live Codex parent before opening the shell.
$directSeen=@{}
$scanFilter="SessionId=$session AND (Name='codex.exe' OR Name='powershell.exe' OR Name='pwsh.exe' OR Name='cmd.exe' OR Name='bash.exe' OR Name='sh.exe')"
function Invoke-DirectScan([bool]$baseline) {
    try { $items=@(Get-LabProcess $scanFilter) }
    catch {
        if ($baseline) { throw }
        Write-Warning "Direct shell scan failed. $($_.Exception.GetBaseException().Message)"
        return
    }
    $received=[datetime]::UtcNow
    $parents=@{}
    $live=@{}
    foreach ($entry in $items) {
        if ($entry.Name -eq 'codex.exe') { $parents[[int]$entry.ProcessId]=$true }
    }
    foreach ($entry in $items) {
        if (!$parents.ContainsKey([int]$entry.ParentProcessId) -or $entry.Name -notmatch $shellPattern) { continue }
        $stamp=Get-LabBorn $entry
        if (!$stamp) { continue }
        $key="$($entry.ProcessId)/$stamp"
        $live[$key]=$true
        if (!$baseline -and !$directSeen.ContainsKey($key)) { Read-DirectShell $entry $received }
    }
    $script:directSeen=$live
}
if ($DirectPollMs) {
    $query="SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND (TargetInstance.Name='codex.exe' OR TargetInstance.Name LIKE 'codex-command-runner%.exe')"
}
$registered=$false
try {
    Register-CimIndicationEvent -Namespace 'root/cimv2' -Query $query -SourceIdentifier $source -ErrorAction Stop | Out-Null
    $registered=$true
    if ($DirectPollMs) {
        Invoke-DirectScan $true
        Write-Host "Direct shell scan enabled. Delay between scans $DirectPollMs ms. MXC and elevated remain on WMI."
    }
    Write-Host "Ready for MXC, elevated and unelevated/direct shells. Observer $observer, session $session, non-elevated. Ctrl+C to stop."
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        if ($DurationSeconds) {
            $remaining=[int][Math]::Ceiling($DurationSeconds-$timer.Elapsed.TotalSeconds)
            if ($remaining -le 0) { break }
        }
        if ($DirectPollMs) {
            Invoke-DirectScan $false
            $notice=Get-Event -SourceIdentifier $source -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $notice) { Start-Sleep -Milliseconds $DirectPollMs }
        } elseif ($DurationSeconds) { $notice=Wait-Event -SourceIdentifier $source -Timeout $remaining }
        else { $notice=Wait-Event -SourceIdentifier $source }
        if ($null -eq $notice) {continue}
        $item=$notice.SourceEventArgs.NewEvent.TargetInstance
        Remove-Event -EventIdentifier $notice.EventIdentifier
        if (!$item.ProcessId -or $item.SessionId -ne $session) {continue}
        if ($item.Name -eq 'codex.exe') { Read-Launch $item mxc ([datetime]::UtcNow) }
        elseif ($item.Name -match $runnerPattern) { Start-RunnerCheck $item }
        elseif ($item.Name -match $shellPattern) { Read-DirectShell $item }
    }
} finally {
    if ($registered) {
        Unregister-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
        Remove-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
    }
}
