// SlinkyPhoenix - single-file Phoenix 1.8.9 auto-launcher/injector with the
// overlay DLL embedded as a resource.  It finds a running Phoenix game (or
// starts Phoenix directly / through the Phoenix Launcher), waits for the game
// window, extracts the embedded DLL to %TEMP% and injects it with
// LoadLibraryW.  When Phoenix updated, it runs the local update pipeline,
// logs the detected version/DLL hash change, injects the freshly built DLL,
// and queues the rebuilt executable to replace itself after this run exits.
//
// Console output starts with "injecting...." followed by [SlinkyPhoenix]
// status lines (and the streamed [phx-update] pipeline output when an update
// runs).  The same status lines are appended to
// %USERPROFILE%\.slinky\phoenix_update\app.log (or SLINKY_STATE_DIR/app.log).
//
// Build: build.cmd (uses the Windows built-in .NET Framework csc.exe)
// Usage: SlinkyPhoenix.exe

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

internal static class Program
{
    private const string ResourceName = "PHX_OVERLAY_DLL";
    private const string BaselineResourceName = "PHX_BASELINE_JSON";
    private const string WatchdogResourceName = "PHX_WATCHDOG_JSON";
    private const string MappingsResourceName = "PHX_MAPPINGS_JSON";
    private const string DefaultDllName = "phx_overlay.dll";
    private static string preferExternalDll = null;
    private static string[] forbiddenPathMarkers = null;
    private const int StartupTimeoutSeconds = 180;
    private const int InjectDelaySeconds = 8;
    // Named timeouts used by the launch/inject/update paths.
    private const int InjectWaitTimeoutMs = 30000;
    private const int UpdaterTimeoutMs = 1200000;
    private const int UpdaterKillWaitMs = 5000;
    // Exit code shared with tools/phoenix_update/mappings.py and update.py
    // when the installed Minecraft/loader version is not supported.
    private const int UnsupportedVersionExitCode = 3;

    private const uint PROCESS_ACCESS = 0x1F0FFF;
    private const uint MEM_COMMIT_RESERVE = 0x3000;
    private const uint MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 0x04;
    private const uint TH32CS_SNAPMODULE = 0x00000008;
    private const uint TH32CS_SNAPMODULE32 = 0x00000010;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, UIntPtr size, uint type, uint protect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, UIntPtr size, uint type);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr written);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr attr, UIntPtr stack, IntPtr start, IntPtr param, uint flags, out uint tid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr h, uint ms);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(IntPtr h, out IntPtr code);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr mod, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "Module32FirstW")]
    private static extern bool Module32FirstW(IntPtr snap, ref MODULEENTRY32W me);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "Module32NextW")]
    private static extern bool Module32NextW(IntPtr snap, ref MODULEENTRY32W me);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MODULEENTRY32W
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExePath;
    }

    private sealed class ProcInfo
    {
        public int Pid;
        public string Name;
        public string ExePath;
        public string CommandLine;
        public bool HasWindow;
        public string WindowTitle;
        public bool IsPhoenix;
    }

    private static readonly object LogLock = new object();
    private static string appLogPath = null;
    private static bool appLogResolved = false;

    private static string GetAppLogPath()
    {
        if (appLogResolved) return appLogPath;
        appLogResolved = true;
        try
        {
            string dir = Env("SLINKY_STATE_DIR").Trim();
            if (dir.Length == 0)
            {
                string home = Env("USERPROFILE").Trim();
                if (home.Length == 0) return null;
                dir = Path.Combine(home, ".slinky\\phoenix_update");
            }
            appLogPath = Path.Combine(dir, "app.log");
        }
        catch { appLogPath = null; }
        return appLogPath;
    }

    private static string AppLogHint()
    {
        try
        {
            string p = GetAppLogPath();
            return string.IsNullOrEmpty(p) ? "app.log" : p;
        }
        catch { return "app.log"; }
    }

    private static void AppendAppLog(string line)
    {
        try
        {
            string p = GetAppLogPath();
            if (string.IsNullOrEmpty(p)) return;
            string dir = Path.GetDirectoryName(p);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            File.AppendAllText(p, line + Environment.NewLine, new UTF8Encoding(false));
        }
        catch { }
    }

    private static void Log(string message)
    {
        if (message == null) message = "";
        lock (LogLock)
        {
            try
            {
                Console.WriteLine("[SlinkyPhoenix] " + message);
                Console.Out.Flush();
            }
            catch { }
            AppendAppLog("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + message);
        }
    }

    private static void LogUpdaterLine(string line)
    {
        if (line == null) line = "";
        lock (LogLock)
        {
            try
            {
                Console.WriteLine(line);
                Console.Out.Flush();
            }
            catch { }
            AppendAppLog("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [updater] " + line);
        }
    }

    private static int Main(string[] args)
    {
        bool postUpdate = false;
        if (args != null)
        {
            foreach (string a in args)
            {
                if (string.Equals(a, "--post-update", StringComparison.OrdinalIgnoreCase)) postUpdate = true;
            }
        }
        try { Console.WriteLine("injecting...."); Console.Out.Flush(); } catch { }

        try
        {
            Log(postUpdate ? "starting (continuing after automatic update)" : "starting");
            bool unsupported = false;
            if (TryAutoUpdate(out unsupported)) return 0;
            if (unsupported) return UnsupportedVersionExitCode;
            int rc = Run();
            Log("finished (exit " + rc + "); log: " + AppLogHint());
            return rc;
        }
        catch (Exception e)
        {
            Log("ERROR: unexpected failure: " + e.Message);
            return 1;
        }
    }

    private static int Run()
    {
        int targetPid = 0;
        Process ownGame = null;
        try
        {
        ProcInfo running = FindPhoenixProcess(null);
        if (running != null)
        {
            targetPid = running.Pid;
            Log("found running Phoenix process: PID " + targetPid +
                (string.IsNullOrEmpty(running.WindowTitle) ? "" : " ('" + running.WindowTitle + "')"));
            if (!WaitForWindow(targetPid, StartupTimeoutSeconds))
            {
                Log("ERROR: game window did not appear within " + StartupTimeoutSeconds + "s (PID " + targetPid + ")");
                return 1;
            }
            Log("game window ready (PID " + targetPid + ")");
        }
        else
        {
            // 1) try direct launch from resolved.json (same as the PowerShell loader)
            Log("no running Phoenix process; launching Phoenix directly ...");
            ownGame = StartPhoenixDirect();
            if (ownGame != null)
            {
                Log("Phoenix started directly (PID " + ownGame.Id + "); waiting for game window ...");
                if (WaitForOwnWindow(ownGame, StartupTimeoutSeconds))
                {
                    targetPid = ownGame.Id;
                    Log("game window ready (PID " + targetPid + ")");
                }
                else
                {
                    Log("WARNING: directly started game did not show a window; stopping it and trying Phoenix Launcher");
                    try { if (!ownGame.HasExited) ownGame.Kill(); } catch { }
                    try { ownGame.Dispose(); } catch { }
                    ownGame = null;
                }
            }

            // 2) fall back to the Phoenix Launcher
            if (targetPid == 0)
            {
                Log("starting Phoenix Launcher ...");
                StartPhoenixLauncher();
                ProcInfo found = WaitForPhoenixProcess(StartupTimeoutSeconds);
                if (found == null)
                {
                    Log("ERROR: Phoenix game process was not found within " + StartupTimeoutSeconds + "s");
                    return 1;
                }
                targetPid = found.Pid;
                Log("Phoenix game process started (PID " + targetPid + "); waiting for game window ...");
                if (!WaitForWindow(targetPid, StartupTimeoutSeconds))
                {
                    Log("ERROR: game window did not appear within " + StartupTimeoutSeconds + "s (PID " + targetPid + ")");
                    return 1;
                }
                Log("game window ready (PID " + targetPid + ")");
            }
        }

        if (ownGame != null)
        {
            try { if (ownGame.HasExited) { Log("ERROR: directly started game exited before injection"); return 1; } }
            catch { Log("ERROR: directly started game exited before injection"); return 1; }
        }

        if (InjectDelaySeconds > 0)
        {
            Log("waiting " + InjectDelaySeconds + "s for the client to initialise ...");
            Thread.Sleep(InjectDelaySeconds * 1000);
        }

        string dllName = MakeSafeDllName(ReadDeployName());
        if (IsModuleLoaded(targetPid, dllName))
        {
            Log("overlay " + dllName + " is already loaded in PID " + targetPid + "; skipping injection");
            return 0;
        }

        // Always inject a copy from a fresh marker-safe temp directory.  The
        // deploy folder path itself is never used as the module path (a folder
        // name may contain a watchdog filename marker, and a future watchdog
        // can also forbid the deployed DLL name).
        string dllPath = null;
        string sourceLabel = "embedded resource";
        if (preferExternalDll != null && File.Exists(preferExternalDll))
        {
            dllPath = CopyDllToSafeTemp(preferExternalDll, dllName);
            if (dllPath != null) sourceLabel = preferExternalDll;
            else Log("WARNING: could not copy " + preferExternalDll + "; falling back to the embedded DLL");
        }
        if (dllPath == null)
        {
            dllPath = ExtractEmbeddedDll(dllName);
            sourceLabel = "embedded resource";
        }
        if (dllPath == null)
        {
            Log("ERROR: could not prepare the overlay DLL (" + dllName + ")");
            return 1;
        }

        DllInfo info = GetDllInfo(dllPath);
        Log("injecting " + dllName + " (" + ShortSha(info.Sha) + ", " + info.Size + " bytes, from " + sourceLabel +
            ") into PID " + targetPid);

        bool ok;
        try
        {
            ok = Inject(targetPid, dllPath);
        }
        finally
        {
            // The loaded image may stay locked until the game exits; try to clean up.
            CleanupTempDll(dllPath);
        }

        if (!ok)
        {
            Log("ERROR: injection failed for PID " + targetPid + " (LoadLibraryW did not complete)");
            return 1;
        }
        Thread.Sleep(800);
        if (IsModuleLoaded(targetPid, dllName))
            Log("injection succeeded: " + dllName + " is loaded in PID " + targetPid);
        else
            Log("WARNING: injection returned success but " + dllName + " is not visible in PID " + targetPid);
        return 0;
        }
        finally
        {
            if (ownGame != null)
            {
                try { ownGame.Dispose(); } catch { }
            }
        }
    }

    private static string[] GetForbiddenPathMarkers()
    {
        if (forbiddenPathMarkers != null) return forbiddenPathMarkers;
        List<string> list = new List<string>();
        try
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(WatchdogResourceName))
            {
                if (s != null)
                {
                    using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                    {
                        JavaScriptSerializer js = new JavaScriptSerializer();
                        Dictionary<string, object> d = js.DeserializeObject(r.ReadToEnd()) as Dictionary<string, object>;
                        Dictionary<string, object> rules = GetDict(d, "rules");
                        if (rules != null)
                        {
                            string fm = GetStr(rules, "filename_marker").Trim().ToLowerInvariant();
                            if (fm.Length > 0 && !list.Contains(fm)) list.Add(fm);
                        }
                    }
                }
            }
        }
        catch { }
        // Historical schema 1 marker; avoid it even if the embedded rules no
        // longer carry a filename marker.
        if (!list.Contains("slinky")) list.Add("slinky");
        forbiddenPathMarkers = list.ToArray();
        return forbiddenPathMarkers;
    }

    private static bool PathHasForbiddenMarker(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string low = path.ToLowerInvariant();
        foreach (string marker in GetForbiddenPathMarkers())
        {
            if (!string.IsNullOrEmpty(marker) && low.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
        }
        return false;
    }

    private static string Sha256Text(string text)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
            StringBuilder sb = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
            return sb.ToString();
        }
    }

    private static string MakeSafeDllName(string preferred)
    {
        if (string.IsNullOrEmpty(preferred)) preferred = DefaultDllName;
        if (!PathHasForbiddenMarker(preferred)) return preferred;
        string seed = preferred + "|" + string.Join("|", GetForbiddenPathMarkers());
        for (int salt = 0; salt < 256; salt++)
        {
            string cand = "o" + Sha256Text(seed + "|" + salt).Substring(0, 12) + ".dll";
            if (!PathHasForbiddenMarker(cand)) return cand;
        }
        return preferred;
    }

    private static string RandomToken(int len)
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        byte[] b = new byte[len];
        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) sb.Append(alphabet[b[i] % alphabet.Length]);
        return sb.ToString();
    }

    private static string AllocateSafeTempDllPath(string dllName)
    {
        List<string> roots = new List<string>();
        List<string> seen = new List<string>();
        try
        {
            string tp = Path.GetTempPath();
            if (!string.IsNullOrEmpty(tp)) roots.Add(tp);
        }
        catch { }
        string v = Env("TEMP"); if (v.Length > 0) roots.Add(v);
        v = Env("TMP"); if (v.Length > 0) roots.Add(v);
        v = Env("LOCALAPPDATA"); if (v.Length > 0) roots.Add(Path.Combine(v, "Temp"));
        v = Env("SystemRoot"); if (v.Length > 0) roots.Add(Path.Combine(v, "Temp"));
        v = Env("ProgramData"); if (v.Length > 0) roots.Add(v);
        v = Env("PUBLIC"); if (v.Length > 0) roots.Add(v);
        foreach (string rawRoot in roots)
        {
            string root = null;
            try { root = Path.GetFullPath(rawRoot); } catch { continue; }
            if (string.IsNullOrEmpty(root) || seen.Contains(root)) continue;
            seen.Add(root);
            if (PathHasForbiddenMarker(root)) continue;
            for (int attempt = 0; attempt < 64; attempt++)
            {
                string sub = "d" + RandomToken(12);
                string dir = Path.Combine(root, sub);
                string full = Path.Combine(dir, dllName);
                if (PathHasForbiddenMarker(full)) continue;
                try
                {
                    Directory.CreateDirectory(dir);
                    return full;
                }
                catch { }
            }
        }
        return null;
    }

    private static void CleanupTempDll(string dllPath)
    {
        if (string.IsNullOrEmpty(dllPath)) return;
        try { File.Delete(dllPath); } catch { }
        try
        {
            string dir = Path.GetDirectoryName(dllPath);
            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) &&
                Directory.GetFileSystemEntries(dir).Length == 0)
            {
                Directory.Delete(dir, false);
            }
        }
        catch { }
    }

    private static string CopyDllToSafeTemp(string sourcePath, string dllName)
    {
        string path = AllocateSafeTempDllPath(dllName);
        if (path == null) return null;
        try
        {
            File.Copy(sourcePath, path, true);
            return path;
        }
        catch
        {
            CleanupTempDll(path);
            return null;
        }
    }

    private static string ReadDeployName()
    {
        try
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string nameFile = Path.Combine(exeDir, "overlay_name.txt");
            if (File.Exists(nameFile))
            {
                string s = File.ReadAllText(nameFile).Trim();
                if (s.Length > 0 && s.Length <= 64 &&
                    s.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                    s.IndexOfAny(new char[] { '\\', '/', ':', '*', '?', '"', '<', '>', '|' }) < 0 &&
                    string.Equals(Path.GetFileName(s), s, StringComparison.Ordinal))
                {
                    return s;
                }
            }
        }
        catch { }
        return DefaultDllName;
    }

    private static string ExtractEmbeddedDll(string dllName)
    {
        string path = AllocateSafeTempDllPath(dllName);
        if (path == null) return null;
        try
        {
            using (Stream src = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (src == null)
                {
                    CleanupTempDll(path);
                    return null;
                }
                using (FileStream dst = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = src.Read(buf, 0, buf.Length)) > 0) dst.Write(buf, 0, n);
                }
                return path;
            }
        }
        catch
        {
            CleanupTempDll(path);
            return null;
        }
    }

    private static bool IsJavaName(string name)
    {
        return string.Equals(name, "javaw", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "javaw.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "java", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "java.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPhoenixName(ProcInfo p)
    {
        if (p == null || !IsJavaName(p.Name)) return false;
        string cl = (p.CommandLine ?? "").ToLowerInvariant();
        string exe = (p.ExePath ?? "").ToLowerInvariant();
        bool mc = cl.Contains("net.minecraft.client.main.main") || cl.Contains("client.jar") || cl.Contains("minecraft");
        bool phx = cl.Contains("phoenix") || exe.Contains("phoenix") || exe.Contains("phoenixlauncher");
        return phx && (mc || p.HasWindow || exe.Contains("phoenixlauncher"));
    }

    private static List<ProcInfo> ListJavaProcesses()
    {
        List<ProcInfo> list = new List<ProcInfo>();
        HashSet<int> seen = new HashSet<int>();

        try
        {
            string query = "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process WHERE Name='javaw.exe' OR Name='java.exe'";
            using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(query))
            using (ManagementObjectCollection results = searcher.Get())
            {
                foreach (ManagementObject mo in results)
                {
                    ProcInfo p = new ProcInfo();
                    p.Pid = Convert.ToInt32(mo["ProcessId"]);
                    p.Name = Convert.ToString(mo["Name"]) ?? "";
                    p.ExePath = Convert.ToString(mo["ExecutablePath"]) ?? "";
                    p.CommandLine = Convert.ToString(mo["CommandLine"]) ?? "";
                    list.Add(p);
                    seen.Add(p.Pid);
                }
            }
        }
        catch { }

        try
        {
            foreach (string name in new string[] { "javaw", "java" })
            {
                foreach (Process proc in Process.GetProcessesByName(name))
                {
                    try
                    {
                        if (seen.Contains(proc.Id)) continue;
                        ProcInfo p = new ProcInfo();
                        p.Pid = proc.Id;
                        p.Name = proc.ProcessName + ".exe";
                        try { p.ExePath = proc.MainModule.FileName; } catch { p.ExePath = ""; }
                        p.CommandLine = "";
                        list.Add(p);
                        seen.Add(proc.Id);
                    }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
        }
        catch { }

        foreach (ProcInfo p in list)
        {
            try
            {
                using (Process gp = Process.GetProcessById(p.Pid))
                {
                    gp.Refresh();
                    p.HasWindow = gp.MainWindowHandle != IntPtr.Zero;
                    p.WindowTitle = gp.MainWindowTitle ?? "";
                }
            }
            catch
            {
                p.HasWindow = false;
                p.WindowTitle = "";
            }
            p.IsPhoenix = IsPhoenixName(p);
        }
        return list;
    }

    private static ProcInfo FindPhoenixProcess(List<ProcInfo> known)
    {
        List<ProcInfo> all = known ?? ListJavaProcesses();
        foreach (ProcInfo p in all)
        {
            if (p.IsPhoenix && p.HasWindow) return p;
        }
        foreach (ProcInfo p in all)
        {
            if (p.IsPhoenix) return p;
        }
        return null;
    }

    private static ProcInfo WaitForPhoenixProcess(int timeoutSeconds)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
        while (DateTime.UtcNow < deadline)
        {
            ProcInfo p = FindPhoenixProcess(null);
            if (p != null && p.HasWindow) return p;
            Thread.Sleep(1000);
        }
        return null;
    }

    private static bool WaitForWindow(int pid, int timeoutSeconds)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    p.Refresh();
                    if (p.HasExited) return false;
                    if (p.MainWindowHandle != IntPtr.Zero) return true;
                }
            }
            catch
            {
                return false;
            }
            Thread.Sleep(500);
        }
        return false;
    }

    private static bool WaitForOwnWindow(Process proc, int timeoutSeconds)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                proc.Refresh();
                if (proc.HasExited) return false;
                if (proc.MainWindowHandle != IntPtr.Zero) return true;
            }
            catch
            {
                return false;
            }
            Thread.Sleep(500);
        }
        return false;
    }

    private static bool IsModuleLoaded(int pid, string moduleName)
    {
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return false;
        try
        {
            MODULEENTRY32W me = new MODULEENTRY32W();
            me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W));
            if (Module32FirstW(snap, ref me))
            {
                do
                {
                    if (string.Equals(me.szModule, moduleName, StringComparison.OrdinalIgnoreCase)) return true;
                } while (Module32NextW(snap, ref me));
            }
            return false;
        }
        finally
        {
            CloseHandle(snap);
        }
    }

    private static bool Inject(int pid, string dllPath)
    {
        string fullPath;
        try { fullPath = Path.GetFullPath(dllPath); }
        catch { return false; }

        byte[] bytes = Encoding.Unicode.GetBytes(fullPath + "\0");
        IntPtr h = OpenProcess(PROCESS_ACCESS, false, pid);
        if (h == IntPtr.Zero) return false;

        IntPtr mem = IntPtr.Zero;
        IntPtr thread = IntPtr.Zero;
        try
        {
            mem = VirtualAllocEx(h, IntPtr.Zero, (UIntPtr)(uint)bytes.Length, MEM_COMMIT_RESERVE, PAGE_READWRITE);
            if (mem == IntPtr.Zero) return false;

            UIntPtr written;
            if (!WriteProcessMemory(h, mem, bytes, (UIntPtr)(uint)bytes.Length, out written)) return false;

            IntPtr kernel32 = GetModuleHandle("kernel32.dll");
            IntPtr loadLibrary = GetProcAddress(kernel32, "LoadLibraryW");
            if (loadLibrary == IntPtr.Zero) return false;

            uint tid;
            thread = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, loadLibrary, mem, 0, out tid);
            if (thread == IntPtr.Zero) return false;

            uint wait = WaitForSingleObject(thread, (uint)InjectWaitTimeoutMs);
            if (wait != 0) return false;

            IntPtr code;
            if (!GetExitCodeThread(thread, out code)) return false;
            return code != IntPtr.Zero;
        }
        finally
        {
            if (thread != IntPtr.Zero) CloseHandle(thread);
            if (mem != IntPtr.Zero) VirtualFreeEx(h, mem, UIntPtr.Zero, MEM_RELEASE);
            CloseHandle(h);
        }
    }

    // ---------- automatic Phoenix update check / DLL+app rebuild ----------

    // Before launching the game, compare the installed Phoenix client.jar hash
    // with the baseline embedded in this executable.  When Phoenix was updated,
    // run the local update pipeline (watchdog rule extraction + remap + release
    // DLL rebuild + app rebuild with the new DLL embedded).  If the pipeline
    // produced a new executable beside us, hand off to it and exit.
    private sealed class EmbeddedMapping
    {
        public string Id;
        public string McVersion;
        public string Loader;
        public string JarSha256;
    }

    private static EmbeddedMapping ReadEmbeddedMapping()
    {
        try
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(MappingsResourceName))
            {
                if (s == null) return null;
                using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    js.MaxJsonLength = int.MaxValue;
                    Dictionary<string, object> d = js.DeserializeObject(r.ReadToEnd()) as Dictionary<string, object>;
                    object[] entries = GetArr(d, "mappings");
                    if (entries == null) return null;
                    foreach (object o in entries)
                    {
                        Dictionary<string, object> e = o as Dictionary<string, object>;
                        if (e == null) continue;
                        object active;
                        if (!e.TryGetValue("active", out active)) continue;
                        bool isActive = active is bool && (bool)active;
                        if (!isActive) continue;
                        EmbeddedMapping m = new EmbeddedMapping();
                        m.Id = GetStr(e, "id").Trim();
                        m.McVersion = GetStr(e, "minecraft_version").Trim();
                        m.Loader = GetStr(e, "loader").Trim();
                        m.JarSha256 = GetStr(e, "jar_sha256").Trim();
                        return m;
                    }
                }
            }
        }
        catch { }
        return null;
    }

    private static string ResolveInstallation(out string instDir, out string resolvedPath)
    {
        instDir = null;
        resolvedPath = null;
        string clientJar = null;
        try
        {
            string envJar = Env("SLINKY_PHOENIX_JAR");
            if (!string.IsNullOrEmpty(envJar) && File.Exists(envJar))
            {
                clientJar = envJar;
                try
                {
                    string d = Path.GetDirectoryName(Path.GetFullPath(envJar));
                    string parent = Path.GetDirectoryName(d);
                    string[] cands = new string[] {
                        Path.Combine(d, "resolved.json"),
                        parent != null ? Path.Combine(parent, "resolved.json") : null
                    };
                    foreach (string c in cands)
                    {
                        if (!string.IsNullOrEmpty(c) && File.Exists(c))
                        {
                            resolvedPath = c;
                            instDir = Path.GetDirectoryName(c);
                            break;
                        }
                    }
                }
                catch { }
                return clientJar;
            }
            string root = GetPhoenixStorageRoot();
            if (root == null) return null;
            instDir = GetPhoenixInstanceDir(root);
            if (instDir == null) return null;
            string rp = Path.Combine(instDir, "resolved.json");
            if (File.Exists(rp))
            {
                resolvedPath = rp;
                Dictionary<string, object> resolved = LoadJsonFile(rp);
                Dictionary<string, object> client = GetDict(resolved, "client");
                if (client != null) clientJar = ResolveRemappedPath(GetStr(client, "path"), root, instDir);
            }
            if (clientJar == null)
            {
                string cj = Path.Combine(instDir, "client\\client.jar");
                if (File.Exists(cj)) clientJar = cj;
            }
            return clientJar;
        }
        catch
        {
            return null;
        }
    }

    private static string FindPhoenixClientJar()
    {
        string instDir, resolvedPath;
        return ResolveInstallation(out instDir, out resolvedPath);
    }

    private sealed class DllInfo
    {
        public bool Exists;
        public string Path;
        public string Sha;
        public long Size;

        public string Describe()
        {
            if (!Exists) return "missing";
            return ShortSha(Sha) + " (" + Size + " bytes)";
        }
    }

    private static string ShortSha(string sha)
    {
        if (string.IsNullOrEmpty(sha)) return "?";
        return sha.Length > 12 ? sha.Substring(0, 12) : sha;
    }

    private static DllInfo GetDllInfo(string path)
    {
        DllInfo info = new DllInfo();
        info.Path = path;
        try
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return info;
            FileInfo fi = new FileInfo(path);
            info.Size = fi.Length;
            info.Sha = ComputeSha256(path);
            info.Exists = !string.IsNullOrEmpty(info.Sha);
        }
        catch { info.Exists = false; }
        return info;
    }

    // deploy.py writes <dll>.new when the deployed DLL is locked by a running
    // game.  Prefer the newer of <dll> / <dll>.new so a stale .new left from
    // an earlier deploy never shadows the file that was just written.
    private static string PickFreshDll(string externalDll)
    {
        try
        {
            bool hasMain = File.Exists(externalDll);
            bool hasNew = File.Exists(externalDll + ".new");
            if (hasNew && !hasMain) return externalDll + ".new";
            if (hasMain && !hasNew) return externalDll;
            if (hasMain && hasNew)
            {
                DateTime tm = File.GetLastWriteTimeUtc(externalDll);
                DateTime tn = File.GetLastWriteTimeUtc(externalDll + ".new");
                return tn >= tm ? externalDll + ".new" : externalDll;
            }
        }
        catch { }
        return null;
    }

    private static string UpdaterLogHint()
    {
        try
        {
            string dir = Env("SLINKY_STATE_DIR").Trim();
            if (dir.Length == 0)
            {
                string home = Env("USERPROFILE").Trim();
                if (home.Length == 0) return "update.log";
                dir = Path.Combine(home, ".slinky\\phoenix_update");
            }
            return Path.Combine(dir, "update.log");
        }
        catch { return "update.log"; }
    }

    private static bool TryAutoUpdate(out bool unsupported)
    {
        unsupported = false;
        try
        {
            string instDir;
            string resolvedPath;
            string clientJar = ResolveInstallation(out instDir, out resolvedPath);

            // ---- runtime Minecraft/loader version detection + gate ----
            string detectedMc = "";
            if (!string.IsNullOrEmpty(resolvedPath) && File.Exists(resolvedPath))
            {
                try
                {
                    Dictionary<string, object> resolved = LoadJsonFile(resolvedPath);
                    detectedMc = GetStr(resolved, "id").Trim();
                }
                catch { }
            }
            EmbeddedMapping mapping = ReadEmbeddedMapping();
            string mappingId = mapping != null ? mapping.Id : "";
            if (mapping != null && !string.IsNullOrEmpty(mapping.McVersion))
            {
                if (string.IsNullOrEmpty(detectedMc))
                {
                    // No resolved.json id: the embedded active mapping set
                    // names the single supported Minecraft version (same rule
                    // as tools/phoenix_update/mappings.py).
                    detectedMc = mapping.McVersion;
                }
                else if (!string.Equals(detectedMc, mapping.McVersion, StringComparison.OrdinalIgnoreCase))
                {
                    // Graceful unsupported-version exit: leave the installation,
                    // the exe and the embedded DLL untouched and do not launch
                    // or inject into another Minecraft/loader version.
                    Log("unsupported Minecraft version '" + detectedMc + "' (this build supports " +
                        mapping.McVersion + "); not updating, launching or injecting");
                    unsupported = true;
                    return false;
                }
            }

            if (string.IsNullOrEmpty(clientJar) || !File.Exists(clientJar))
            {
                Log("Phoenix client.jar not found; skipping automatic update");
                return false;
            }

            string embedded = mapping != null ? mapping.JarSha256 : null;
            if (string.IsNullOrEmpty(embedded)) embedded = ReadEmbeddedBaselineHash();
            if (string.IsNullOrEmpty(embedded))
            {
                Log("WARNING: no embedded jar hash available; skipping automatic update");
                return false;
            }
            string actual = ComputeSha256(clientJar);
            if (string.IsNullOrEmpty(actual))
            {
                Log("WARNING: could not hash " + clientJar + "; skipping automatic update");
                return false;
            }
            if (string.Equals(embedded, actual, StringComparison.OrdinalIgnoreCase))
            {
                Log("version check: Minecraft " + (detectedMc.Length > 0 ? detectedMc : "?") +
                    ", jar " + ShortSha(actual) + " matches embedded mapping " +
                    (mappingId.Length > 0 ? mappingId : "baseline") + " (up to date)");
                return false;
            }

            Log("Phoenix update detected: Minecraft " + (detectedMc.Length > 0 ? detectedMc : "?") +
                ", jar " + ShortSha(embedded) + " -> " + ShortSha(actual));
            Log("mapping: embedded " + (mappingId.Length > 0 ? mappingId : "baseline") +
                "; an updated mapping set will be built for the new jar");

            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string root = null;
            string updater = FindUpdater(exeDir, out root);
            if (string.IsNullOrEmpty(updater))
            {
                Log("WARNING: auto-update pipeline not found (looked beside the exe, source_root.txt, parent folders, " +
                    "SLINKY_SOURCE_ROOT); launching with the existing embedded DLL");
                return false;
            }
            string pythonExe = null;
            List<string> prefix = null;
            if (!FindPython(out pythonExe, out prefix))
            {
                Log("WARNING: Python not found; auto-update skipped, launching with the existing embedded DLL");
                return false;
            }

            string oldDeployName = ReadDeployName();
            string oldExternalDll = Path.Combine(exeDir, oldDeployName);
            string oldDllPath = PickFreshDll(oldExternalDll);
            DllInfo oldInfo = GetDllInfo(oldDllPath);
            Log("current overlay DLL: " + oldInfo.Describe() +
                (string.IsNullOrEmpty(oldDllPath) ? "" : " [" + oldDllPath + "]"));

            Log("running updater: " + updater + (root != null ? " (source root: " + root + ")" : ""));
            DateTime started = DateTime.UtcNow;
            int updaterExit = -1;
            bool ok = RunUpdater(pythonExe, prefix, updater, root, exeDir, out updaterExit);
            double elapsed = (DateTime.UtcNow - started).TotalSeconds;
            if (!ok)
            {
                if (updaterExit == UnsupportedVersionExitCode)
                {
                    Log("unsupported version reported by the updater (exit 3); not launching or injecting");
                    unsupported = true;
                    return false;
                }
                Log("WARNING: auto-update failed (exit " + updaterExit + ", " + elapsed.ToString("0.0") +
                    "s); existing sources/DLL kept; details: " + UpdaterLogHint());
                return false;
            }
            Log("auto-update finished successfully (exit 0, " + elapsed.ToString("0.0") + "s)");

            // The freshly deployed DLL is used directly for this run; this
            // process keeps its console/log so the update and injection are
            // visible in one place.  The rebuilt executable (.new) is swapped
            // in after this process exits.
            string newDeployName = ReadDeployName();
            string externalDll = Path.Combine(exeDir, newDeployName);
            string freshDll = PickFreshDll(externalDll);
            DllInfo newInfo = GetDllInfo(freshDll);
            if (!newInfo.Exists)
            {
                Log("WARNING: updater finished but the deployed DLL was not found (" + externalDll +
                    "); using the embedded DLL");
            }
            else
            {
                bool changed = !oldInfo.Exists || !string.Equals(oldInfo.Sha, newInfo.Sha, StringComparison.OrdinalIgnoreCase);
                if (changed)
                    Log("overlay DLL changed: " + oldInfo.Describe() + " -> " + newInfo.Describe() + " [" + freshDll + "]");
                else
                    Log("overlay DLL rebuilt with the same hash: " + newInfo.Describe() + " [" + freshDll + "]");
                preferExternalDll = freshDll;
            }

            string target = Path.Combine(exeDir, "SlinkyPhoenix.exe");
            string newExe = target + ".new";
            if (File.Exists(newExe))
            {
                DllInfo exeInfo = GetDllInfo(newExe);
                if (ScheduleSelfReplace(target, newExe))
                    Log("executable updated: " + exeInfo.Describe() + " [" + newExe +
                        "]; it will replace " + target + " after this run exits");
                else
                    Log("WARNING: executable update exists at " + newExe + " but replacement could not be queued");
            }
            else
            {
                Log("executable already up to date beside this process (no .new replacement pending)");
            }

            if (!string.IsNullOrEmpty(preferExternalDll))
                Log("continuing to launch/inject with the updated overlay DLL");
            return false;
        }
        catch (Exception e)
        {
            Log("WARNING: automatic update check failed: " + e.Message);
            return false;
        }
    }

    private static string ComputeSha256(string path)
    {
        try
        {
            using (FileStream fs = File.OpenRead(path))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }
        catch
        {
            return null;
        }
    }

    private static string ReadEmbeddedBaselineHash()
    {
        try
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(BaselineResourceName))
            {
                if (s == null) return null;
                using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    Dictionary<string, object> d = js.DeserializeObject(r.ReadToEnd()) as Dictionary<string, object>;
                    return GetStr(d, "jar_sha256").Trim();
                }
            }
        }
        catch
        {
            return null;
        }
    }

    private static string FindUpdater(string exeDir, out string root)
    {
        root = null;
        try
        {
            string envRoot = Env("SLINKY_SOURCE_ROOT");
            if (!string.IsNullOrEmpty(envRoot))
            {
                string s = Path.Combine(envRoot, "tools\\phoenix_update\\update.py");
                if (File.Exists(s) && File.Exists(Path.Combine(envRoot, "CMakeLists.txt")))
                {
                    root = envRoot;
                    return s;
                }
            }
            try
            {
                DirectoryInfo d = new DirectoryInfo(exeDir.TrimEnd('\\', '/'));
                for (int i = 0; i < 8 && d != null; i++, d = d.Parent)
                {
                    string s = Path.Combine(d.FullName, "tools\\phoenix_update\\update.py");
                    if (File.Exists(s) && File.Exists(Path.Combine(d.FullName, "CMakeLists.txt")))
                    {
                        root = d.FullName;
                        return s;
                    }
                }
            }
            catch { }
            string[] txts = new string[] {
                Path.Combine(exeDir, "tools\\source_root.txt"),
                Path.Combine(exeDir, "source_root.txt")
            };
            foreach (string p in txts)
            {
                if (!File.Exists(p)) continue;
                try
                {
                    string v = File.ReadAllText(p).Trim();
                    if (v.Length == 0) continue;
                    if (!Path.IsPathRooted(v)) v = Path.GetFullPath(Path.Combine(exeDir, v));
                    if (File.Exists(Path.Combine(v, "CMakeLists.txt")))
                    {
                        string s = Path.Combine(v, "tools\\phoenix_update\\update.py");
                        if (File.Exists(s))
                        {
                            root = v;
                            return s;
                        }
                        string s2 = Path.Combine(exeDir, "tools\\phoenix_update\\update.py");
                        if (File.Exists(s2))
                        {
                            root = v;
                            return s2;
                        }
                    }
                }
                catch { }
            }
            // Conventional source-tree locations (no hardcoded user name) so a
            // portable copy can still find the update pipeline when source_root.txt
            // is missing or stale.
            string home = Env("USERPROFILE");
            if (!string.IsNullOrEmpty(home))
            {
                string[] guesses = new string[] {
                    Path.Combine(home, "OpenSlinky"),
                    Path.Combine(home, "Desktop\\OpenSlinky-GitHub"),
                    Path.Combine(home, "Desktop\\OpenSlinky")
                };
                foreach (string g in guesses)
                {
                    try
                    {
                        string s = Path.Combine(g, "tools\\phoenix_update\\update.py");
                        if (File.Exists(s) && File.Exists(Path.Combine(g, "CMakeLists.txt")))
                        {
                            root = g;
                            return s;
                        }
                    }
                    catch { }
                }
            }
            string local = Path.Combine(exeDir, "tools\\phoenix_update\\update.py");
            if (File.Exists(local)) return local;
        }
        catch { }
        return null;
    }

    private static bool FindPython(out string exe, out List<string> prefix)
    {
        exe = null;
        prefix = new List<string>();
        try
        {
            string pathVar = Env("PATH");
            string[] dirs = pathVar.Split(';');
            foreach (string raw in dirs)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                string d = raw.Trim().Trim('"');
                if (d.Length == 0) continue;
                foreach (string n in new string[] { "python.exe", "python3.exe" })
                {
                    try
                    {
                        string c = Path.Combine(d, n);
                        if (File.Exists(c)) { exe = c; return true; }
                    }
                    catch { }
                }
            }
            foreach (string raw in dirs)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                string d = raw.Trim().Trim('"');
                if (d.Length == 0) continue;
                try
                {
                    string c = Path.Combine(d, "py.exe");
                    if (File.Exists(c)) { exe = c; prefix.Add("-3"); return true; }
                }
                catch { }
            }
            List<string> roots = new List<string>();
            string la = Path.Combine(Env("LOCALAPPDATA"), "Programs\\Python");
            if (Directory.Exists(la)) roots.Add(la);
            string pf = Env("ProgramFiles");
            if (Directory.Exists(pf)) roots.Add(pf);
            foreach (string root in roots)
            {
                try
                {
                    string[] ds = Directory.GetDirectories(root, "Python*");
                    Array.Sort(ds, StringComparer.OrdinalIgnoreCase);
                    Array.Reverse(ds);
                    foreach (string d in ds)
                    {
                        string c = Path.Combine(d, "python.exe");
                        if (File.Exists(c)) { exe = c; return true; }
                    }
                }
                catch { }
            }
        }
        catch { }
        return false;
    }

    private static bool RunUpdater(string pythonExe, List<string> prefix, string updater,
                                   string root, string exeDir, out int exitCode)
    {
        exitCode = -1;
        try
        {
            StringBuilder args = new StringBuilder();
            foreach (string pfx in prefix)
            {
                if (args.Length > 0) args.Append(' ');
                args.Append(pfx);
            }
            if (args.Length > 0) args.Append(' ');
            args.Append(QuoteArg(updater));
            if (!string.IsNullOrEmpty(root))
            {
                args.Append(" --source-root ").Append(QuoteArg(root));
                string appDir = Path.GetFullPath(Path.Combine(root, "app")).TrimEnd('\\', '/');
                string curDir = Path.GetFullPath(exeDir).TrimEnd('\\', '/');
                if (!string.Equals(appDir, curDir, StringComparison.OrdinalIgnoreCase))
                {
                    args.Append(" --deploy-dir ").Append(QuoteArg(curDir));
                }
            }
            // No --quiet: the pipeline logs each step (version detect, mapping,
            // watchdog rules, remap, build, verify, DLL deploy) and we stream
            // those lines to the console and to app.log.
            args.Append(" --force");

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = pythonExe;
            psi.Arguments = args.ToString();
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            try { psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8"; } catch { }

            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null) LogUpdaterLine(e.Data);
                };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null) LogUpdaterLine("[stderr] " + e.Data);
                };
                if (!p.Start()) return false;
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(UpdaterTimeoutMs))
                {
                    try { p.Kill(); } catch { }
                    // Give the killed updater a moment to release files.
                    try { p.WaitForExit(UpdaterKillWaitMs); } catch { }
                    exitCode = -2;
                    return false;
                }
                // Flush any remaining asynchronous output lines.
                try { p.WaitForExit(); } catch { }
                exitCode = p.ExitCode;
                return exitCode == 0;
            }
        }
        catch (Exception e)
        {
            Log("WARNING: could not run the updater: " + e.Message);
            return false;
        }
    }

    // Queue a small detached cmd script that waits for this process to exit
    // and then moves SlinkyPhoenix.exe.new over SlinkyPhoenix.exe.  This run
    // continues and injects the freshly deployed DLL itself, so the update and
    // the re-injection stay visible in the same console/log.
    private static bool ScheduleSelfReplace(string target, string newExe)
    {
        try
        {
            int pid;
            using (Process current = Process.GetCurrentProcess()) { pid = current.Id; }
            string script = Path.Combine(Path.GetTempPath(), "phx_selfupdate_" + pid + ".cmd");
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("@echo off");
            sb.AppendLine("setlocal");
            sb.AppendLine(":wait");
            sb.AppendLine("tasklist /FI \"PID eq " + pid + "\" /NH 2>nul | find /I \"" + pid + "\" >nul");
            sb.AppendLine("if not errorlevel 1 (");
            sb.AppendLine("  ping -n 2 127.0.0.1 >nul");
            sb.AppendLine("  goto wait");
            sb.AppendLine(")");
            sb.AppendLine("set /a tries=0");
            sb.AppendLine(":movetry");
            sb.AppendLine("set /a tries+=1");
            sb.AppendLine("move /Y \"" + newExe + "\" \"" + target + "\" >nul 2>nul");
            sb.AppendLine("if errorlevel 1 if %tries% lss 15 (");
            sb.AppendLine("  ping -n 2 127.0.0.1 >nul");
            sb.AppendLine("  goto movetry");
            sb.AppendLine(")");
            sb.AppendLine("del \"%~f0\" >nul 2>nul");
            File.WriteAllText(script, sb.ToString(), Encoding.ASCII);

            ProcessStartInfo psi = new ProcessStartInfo();
            string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            psi.FileName = Path.Combine(systemDir, "cmd.exe");
            psi.Arguments = "/c \"" + script + "\"";
            psi.WorkingDirectory = Path.GetTempPath();
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            using (Process p = Process.Start(psi))
            {
                if (p == null) return false;
            }
            return true;
        }
        catch (Exception e)
        {
            Log("WARNING: could not queue executable replacement: " + e.Message);
            return false;
        }
    }

    // ---------- Phoenix direct launch from resolved.json ----------

    private static string Env(string name)
    {
        return Environment.GetEnvironmentVariable(name) ?? "";
    }

    private static string GetPhoenixStorageRoot()
    {
        List<string> candidates = new List<string>();
        if (Env("APPDATA").Length > 0) candidates.Add(Path.Combine(Env("APPDATA"), "PhoenixLauncher"));
        if (Env("APPDATA").Length > 0)
        {
            string settings = Path.Combine(Env("APPDATA"), "PhoenixLauncher", "settings.json");
            if (File.Exists(settings))
            {
                try
                {
                    Dictionary<string, object> s = LoadJsonFile(settings);
                    Dictionary<string, object> gs = GetDict(s, "gameSettings");
                    Dictionary<string, object> sd = GetDict(gs, "storageDirectory");
                    string p = GetStr(sd, "path");
                    if (!string.IsNullOrEmpty(p)) candidates.Add(p);
                }
                catch { }
            }
        }
        if (Env("LOCALAPPDATA").Length > 0) candidates.Add(Path.Combine(Env("LOCALAPPDATA"), "PhoenixLauncher"));
        if (Env("ProgramData").Length > 0) candidates.Add(Path.Combine(Env("ProgramData"), "PhoenixLauncher"));

        foreach (string c in candidates)
        {
            if (string.IsNullOrEmpty(c)) continue;
            if (Directory.Exists(Path.Combine(c, "instances")) ||
                Directory.Exists(Path.Combine(c, "runtime")) ||
                Directory.Exists(Path.Combine(c, "shared")))
            {
                return c;
            }
        }
        foreach (string c in candidates)
        {
            if (!string.IsNullOrEmpty(c) && Directory.Exists(c)) return c;
        }
        return null;
    }

    private static string GetPhoenixInstanceDir(string root)
    {
        List<string> names = new List<string>();
        string dot = Path.Combine(root, ".instance");
        if (File.Exists(dot))
        {
            try
            {
                Dictionary<string, object> j = LoadJsonFile(dot);
                string n = GetStr(j, "name");
                if (!string.IsNullOrEmpty(n)) names.Add(n);
            }
            catch { }
        }
        names.Add("Phoenix 1.8.9");
        string instRoot = Path.Combine(root, "instances");
        if (Directory.Exists(instRoot))
        {
            try
            {
                foreach (string d in Directory.GetDirectories(instRoot))
                {
                    string n = Path.GetFileName(d);
                    if (!names.Contains(n)) names.Add(n);
                }
            }
            catch { }
        }
        foreach (string n in names)
        {
            string d = Path.Combine(Path.Combine(root, "instances"), n);
            if (File.Exists(Path.Combine(d, "resolved.json"))) return d;
        }
        if (File.Exists(Path.Combine(root, "resolved.json"))) return root;
        return null;
    }

    private static string ResolveRemappedPath(string p, string root, string instDir)
    {
        if (string.IsNullOrEmpty(p)) return null;
        if (File.Exists(p)) return p;
        string norm = p.Replace('/', '\\');

        foreach (string marker in new string[] { "\\shared\\libraries\\", "\\shared\\assets\\" })
        {
            int i = norm.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (i >= 0)
            {
                string rel = norm.Substring(i + 1);
                string cand = Path.Combine(root, rel);
                if (File.Exists(cand)) return cand;
            }
        }
        int k = norm.IndexOf("\\instances\\", StringComparison.OrdinalIgnoreCase);
        if (k >= 0)
        {
            string after = norm.Substring(k + "\\instances\\".Length);
            int j = after.IndexOf('\\');
            if (j >= 0)
            {
                string cand = Path.Combine(instDir, after.Substring(j + 1));
                if (File.Exists(cand)) return cand;
            }
        }
        int r = norm.IndexOf("\\runtime\\java\\", StringComparison.OrdinalIgnoreCase);
        if (r >= 0)
        {
            string cand = Path.Combine(root, norm.Substring(r + 1));
            if (File.Exists(cand)) return cand;
        }
        return null;
    }

    private static string FindJavaExe(string root, Dictionary<string, object> resolved)
    {
        List<string> cands = new List<string>();
        string javaName = "";
        Dictionary<string, object> java = GetDict(resolved, "java");
        if (java != null) javaName = GetStr(java, "name");
        string runtimeJava = Path.Combine(root, "runtime\\java");
        if (!string.IsNullOrEmpty(javaName))
        {
            string[] exes = new string[] { "javaw.exe", "java.exe" };
            foreach (string exe in exes) cands.Add(Path.Combine(Path.Combine(runtimeJava, javaName), "bin\\" + exe));
        }
        if (Directory.Exists(runtimeJava))
        {
            try
            {
                foreach (string d in Directory.GetDirectories(runtimeJava))
                {
                    cands.Add(Path.Combine(d, "bin\\javaw.exe"));
                    cands.Add(Path.Combine(d, "bin\\java.exe"));
                }
            }
            catch { }
        }
        if (Env("JAVA_HOME").Length > 0)
        {
            cands.Add(Path.Combine(Env("JAVA_HOME"), "bin\\javaw.exe"));
            cands.Add(Path.Combine(Env("JAVA_HOME"), "bin\\java.exe"));
        }
        foreach (string c in cands)
        {
            if (!string.IsNullOrEmpty(c) && File.Exists(c)) return c;
        }
        try
        {
            string pathVar = Env("PATH");
            foreach (string dir in pathVar.Split(';'))
            {
                if (string.IsNullOrEmpty(dir)) continue;
                string d = dir.Trim().Trim('"');
                foreach (string exe in new string[] { "javaw.exe", "java.exe" })
                {
                    string c = Path.Combine(d, exe);
                    if (File.Exists(c)) return c;
                }
            }
        }
        catch { }
        return null;
    }

    private static string QuoteArg(string a)
    {
        if (a == null) return "\"\"";
        if (a.IndexOfAny(new char[] { ' ', '\t', '"' }) >= 0)
        {
            string escaped = System.Text.RegularExpressions.Regex.Replace(a, "(\\\\*)\"", "$1$1\\\"");
            escaped = System.Text.RegularExpressions.Regex.Replace(escaped, "(\\\\+)$", "$1$1");
            return "\"" + escaped + "\"";
        }
        return a;
    }

    private static List<string> ExpandArgTemplate(object templates, Dictionary<string, string> vars)
    {
        List<string> output = new List<string>();
        if (templates == null) return output;
        object[] arr = templates as object[];
        IEnumerable<object> seq = arr != null ? (IEnumerable<object>)arr : new object[] { templates };
        foreach (object t in seq)
        {
            if (t == null) continue;
            string s = Convert.ToString(t);
            foreach (KeyValuePair<string, string> kv in vars)
            {
                s = s.Replace("${" + kv.Key + "}", kv.Value ?? "");
            }
            s = System.Text.RegularExpressions.Regex.Replace(s, "\\$\\{[^}]+\\}", "");
            if (s.Length > 0) output.Add(s);
        }
        return output;
    }

    private static Process StartPhoenixDirect()
    {
        try
        {
            string root = GetPhoenixStorageRoot();
            if (root == null) return null;
            string instDir = GetPhoenixInstanceDir(root);
            if (instDir == null) return null;

            string resolvedPath = Path.Combine(instDir, "resolved.json");
            Dictionary<string, object> resolved = LoadJsonFile(resolvedPath);
            if (resolved == null) return null;

            string javaExe = FindJavaExe(root, resolved);
            if (javaExe == null) return null;

            string natives = Path.Combine(instDir, "natives");
            if (!Directory.Exists(natives)) Directory.CreateDirectory(natives);
            string gameDir = Path.Combine(instDir, "minecraft");
            if (!Directory.Exists(gameDir)) Directory.CreateDirectory(gameDir);
            string assetsDir = Path.Combine(root, "shared\\assets");
            if (!Directory.Exists(assetsDir))
            {
                string alt = Path.Combine(root, "assets");
                if (Directory.Exists(alt)) assetsDir = alt;
            }

            List<string> cp = new List<string>();
            object[] libraries = GetArr(resolved, "libraries");
            if (libraries != null)
            {
                foreach (object lo in libraries)
                {
                    Dictionary<string, object> lib = lo as Dictionary<string, object>;
                    if (lib == null) continue;
                    string lp = ResolveRemappedPath(GetStr(lib, "path"), root, instDir);
                    if (lp != null) cp.Add(lp);
                }
            }
            string clientJar = null;
            Dictionary<string, object> client = GetDict(resolved, "client");
            if (client != null) clientJar = ResolveRemappedPath(GetStr(client, "path"), root, instDir);
            if (clientJar == null)
            {
                string cj = Path.Combine(instDir, "client\\client.jar");
                if (File.Exists(cj)) clientJar = cj;
            }
            if (clientJar == null) return null;
            cp.Add(clientJar);

            string assetIndex = "1.8";
            Dictionary<string, object> ai = GetDict(resolved, "asset_index");
            if (ai != null && !string.IsNullOrEmpty(GetStr(ai, "id"))) assetIndex = GetStr(ai, "id");
            string versionName = GetStr(resolved, "id");
            if (string.IsNullOrEmpty(versionName)) versionName = "1.8.9";
            string mainClass = GetStr(resolved, "main_class");
            if (string.IsNullOrEmpty(mainClass)) mainClass = "net.minecraft.client.main.Main";
            string kind = GetStr(resolved, "kind");
            if (string.IsNullOrEmpty(kind)) kind = "release";

            Dictionary<string, string> vars = new Dictionary<string, string>(StringComparer.Ordinal);
            vars["natives_directory"] = natives;
            vars["launcher_name"] = "phoenix";
            vars["launcher_version"] = "1.0";
            vars["classpath"] = string.Join(";", cp.ToArray());
            vars["classpath_separator"] = ";";
            vars["library_directory"] = Path.Combine(root, "shared\\libraries");
            vars["version_name"] = versionName;
            vars["game_directory"] = gameDir;
            vars["assets_root"] = assetsDir;
            vars["assets_index_name"] = assetIndex;
            vars["auth_player_name"] = "Anonymous";
            vars["auth_uuid"] = "00000000000000000000000000000000";
            vars["auth_access_token"] = "0";
            vars["auth_session"] = "0";
            vars["auth_xuid"] = "0";
            vars["user_type"] = "legacy";
            vars["user_properties"] = "{}";
            vars["version_type"] = kind;
            vars["game_assets"] = assetsDir;

            Dictionary<string, object> arguments = GetDict(resolved, "arguments");
            List<string> jvmArgs = new List<string>();
            List<string> gameArgs = new List<string>();
            if (arguments != null)
            {
                jvmArgs = ExpandArgTemplate(GetArr(arguments, "jvm"), vars);
                gameArgs = ExpandArgTemplate(GetArr(arguments, "game"), vars);
            }
            bool hasXmx = false;
            foreach (string a in jvmArgs) { if (a.StartsWith("-Xmx", StringComparison.Ordinal)) { hasXmx = true; break; } }
            if (!hasXmx) jvmArgs.Insert(0, "-Xmx4096M");

            List<string> allArgs = new List<string>();
            allArgs.AddRange(jvmArgs);
            allArgs.Add(mainClass);
            allArgs.AddRange(gameArgs);

            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < allArgs.Count; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(QuoteArg(allArgs[i]));
            }

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = javaExe;
            psi.Arguments = sb.ToString();
            psi.WorkingDirectory = gameDir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            Process proc = Process.Start(psi);
            if (proc == null) return null;
            bool exited = false;
            try { exited = proc.HasExited; } catch { }
            if (exited)
            {
                try { proc.Dispose(); } catch { }
                return null;
            }
            return proc;
        }
        catch
        {
            return null;
        }
    }

    private static void StartPhoenixLauncher()
    {
        try
        {
            Process[] existing = Process.GetProcessesByName("Phoenix Launcher");
            bool launcherRunning = existing != null && existing.Length > 0;
            if (existing != null)
            {
                foreach (Process ep in existing)
                {
                    try { ep.Dispose(); } catch { }
                }
            }
            if (launcherRunning) return;

            string launcher = FindPhoenixLauncherExe();
            if (launcher == null) return;
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = launcher;
            psi.UseShellExecute = true;
            using (Process started = Process.Start(psi))
            {
                if (started == null) return;
            }
        }
        catch { }
    }

    private static string FindPhoenixLauncherExe()
    {
        List<string> cands = new List<string>();
        foreach (string baseDir in new string[] { Env("ProgramFiles"), Env("ProgramFiles(x86)"), Env("LOCALAPPDATA"), Env("ProgramData") })
        {
            if (baseDir.Length > 0) cands.Add(Path.Combine(baseDir, "Phoenix Launcher\\Phoenix Launcher.exe"));
        }
        foreach (string c in cands)
        {
            if (File.Exists(c)) return c;
        }
        return null;
    }

    // ---------- minimal JSON helpers (JavaScriptSerializer returns Dictionary<string,object>/object[]) ----------

    private static Dictionary<string, object> LoadJsonFile(string path)
    {
        string text = File.ReadAllText(path);
        JavaScriptSerializer js = new JavaScriptSerializer();
        js.MaxJsonLength = int.MaxValue;
        return js.DeserializeObject(text) as Dictionary<string, object>;
    }

    private static Dictionary<string, object> GetDict(Dictionary<string, object> d, string key)
    {
        if (d == null) return null;
        object v;
        if (!d.TryGetValue(key, out v) || v == null) return null;
        return v as Dictionary<string, object>;
    }

    private static object[] GetArr(Dictionary<string, object> d, string key)
    {
        if (d == null) return null;
        object v;
        if (!d.TryGetValue(key, out v) || v == null) return null;
        return v as object[];
    }

    private static string GetStr(Dictionary<string, object> d, string key)
    {
        if (d == null) return "";
        object v;
        if (!d.TryGetValue(key, out v) || v == null) return "";
        return Convert.ToString(v);
    }
}
