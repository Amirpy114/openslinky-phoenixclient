// SlinkyPhoenix - single-file Phoenix 1.8.9 auto-launcher/injector with the
// overlay DLL embedded as a resource.  It finds a running Phoenix game (or
// starts Phoenix directly / through the Phoenix Launcher), waits for the game
// window, extracts the embedded DLL to %TEMP% and injects it with
// LoadLibraryW.  The only console output is "injecting...." and it writes no
// log files.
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
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

internal static class Program
{
    private const string ResourceName = "PHX_OVERLAY_DLL";
    private const string DefaultDllName = "phx_overlay.dll";
    private const int StartupTimeoutSeconds = 180;
    private const int InjectDelaySeconds = 8;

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

    private static int Main(string[] args)
    {
        try
        {
            Console.WriteLine("injecting....");
            Console.Out.Flush();
        }
        catch { }

        try
        {
            return Run();
        }
        catch
        {
            return 1;
        }
    }

    private static int Run()
    {
        int targetPid = 0;
        Process ownGame = null;

        ProcInfo running = FindPhoenixProcess(null);
        if (running != null)
        {
            targetPid = running.Pid;
            if (!WaitForWindow(targetPid, StartupTimeoutSeconds)) return 1;
        }
        else
        {
            // 1) try direct launch from resolved.json (same as the PowerShell loader)
            ownGame = StartPhoenixDirect();
            if (ownGame != null)
            {
                if (WaitForOwnWindow(ownGame, StartupTimeoutSeconds))
                {
                    targetPid = ownGame.Id;
                }
                else
                {
                    try { if (!ownGame.HasExited) ownGame.Kill(); } catch { }
                    ownGame = null;
                }
            }

            // 2) fall back to the Phoenix Launcher
            if (targetPid == 0)
            {
                StartPhoenixLauncher();
                ProcInfo found = WaitForPhoenixProcess(StartupTimeoutSeconds);
                if (found == null) return 1;
                targetPid = found.Pid;
                if (!WaitForWindow(targetPid, StartupTimeoutSeconds)) return 1;
            }
        }

        if (ownGame != null)
        {
            try { if (ownGame.HasExited) return 1; } catch { return 1; }
        }

        if (InjectDelaySeconds > 0) Thread.Sleep(InjectDelaySeconds * 1000);

        string dllName = ReadDeployName();
        if (IsModuleLoaded(targetPid, dllName)) return 0;

        string dllPath = ExtractEmbeddedDll(dllName);
        if (dllPath == null) return 1;

        bool ok = Inject(targetPid, dllPath);

        // The loaded image may stay locked until the game exits; try to clean up.
        try { File.Delete(dllPath); } catch { }

        if (!ok) return 1;
        Thread.Sleep(800);
        return 0;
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
        try
        {
            using (Stream src = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (src == null) return null;
                string path = Path.Combine(Path.GetTempPath(), dllName);
                try { if (File.Exists(path)) File.Delete(path); } catch { }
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
                    if (seen.Contains(proc.Id)) continue;
                    ProcInfo p = new ProcInfo();
                    p.Pid = proc.Id;
                    p.Name = proc.ProcessName + ".exe";
                    try { p.ExePath = proc.MainModule.FileName; } catch { p.ExePath = ""; }
                    p.CommandLine = "";
                    list.Add(p);
                    seen.Add(proc.Id);
                }
            }
        }
        catch { }

        foreach (ProcInfo p in list)
        {
            try
            {
                Process gp = Process.GetProcessById(p.Pid);
                gp.Refresh();
                p.HasWindow = gp.MainWindowHandle != IntPtr.Zero;
                p.WindowTitle = gp.MainWindowTitle ?? "";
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
                Process p = Process.GetProcessById(pid);
                p.Refresh();
                if (p.HasExited) return false;
                if (p.MainWindowHandle != IntPtr.Zero) return true;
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

            uint wait = WaitForSingleObject(thread, 30000);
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
            if (proc == null || proc.HasExited) return null;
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
            if (existing != null && existing.Length > 0) return;

            string launcher = FindPhoenixLauncherExe();
            if (launcher == null) return;
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = launcher;
            psi.UseShellExecute = true;
            Process.Start(psi);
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
