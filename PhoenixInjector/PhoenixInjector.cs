// PhoenixInjector - inject slinky.dll into a running Phoenix 1.8.9 game process.
//
// Build (no Visual Studio needed, uses the .NET Framework C# compiler):
//   build.cmd
// Usage:
//   PhoenixInjector.exe                 find running Phoenix, inject slinky.dll beside this exe
//   PhoenixInjector.exe --check         only detect / show the target process
//   PhoenixInjector.exe --list          list java/javaw processes
//   PhoenixInjector.exe --pid 1234      target a specific pid
//   PhoenixInjector.exe --dll path.dll  use a specific DLL
//   PhoenixInjector.exe --no-pause      never wait for a key at the end
//
// The injector writes the DLL path into the target process with WriteProcessMemory,
// starts a remote thread on LoadLibraryW and waits for it to return. The DLL's
// DllMain starts the client, so loading it is the whole job.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

internal static class Program
{
    private const uint PROCESS_ACCESS =
        0x0002 | // PROCESS_CREATE_THREAD
        0x0008 | // PROCESS_VM_OPERATION
        0x0010 | // PROCESS_VM_READ
        0x0020 | // PROCESS_VM_WRITE
        0x0400;  // PROCESS_QUERY_INFORMATION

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
        public DateTime Started;
        public bool IsPhoenix;
        public bool IsMinecraft;
    }

    private static bool _noPause;
    private static bool _checkOnly;
    private static bool _listOnly;
    private static bool _force;
    private static string _explicitDll;
    private static string _nameFilter;
    private static int _pidFilter;

    private static void WriteColored(string text, ConsoleColor color)
    {
        try
        {
            Console.ForegroundColor = color;
            Console.WriteLine(text);
            Console.ResetColor();
        }
        catch
        {
            Console.WriteLine(text);
        }
    }

    private static void Step(string text) { WriteColored("[*] " + text, ConsoleColor.Cyan); }
    private static void Ok(string text) { WriteColored("[+] " + text, ConsoleColor.Green); }
    private static void Warn(string text) { WriteColored("[!] " + text, ConsoleColor.Yellow); }
    private static void Fail(string text) { WriteColored("[-] " + text, ConsoleColor.Red); }

    private static void Usage()
    {
        Console.WriteLine("PhoenixInjector - inject slinky.dll into a running Phoenix 1.8.9 process");
        Console.WriteLine();
        Console.WriteLine("Usage: PhoenixInjector.exe [options]");
        Console.WriteLine();
        Console.WriteLine("  --dll <path>      slinky.dll to inject (default: slinky.dll beside this exe)");
        Console.WriteLine("  --pid <pid>       target a specific process id");
        Console.WriteLine("  --name <text>     target a process by name / command-line substring");
        Console.WriteLine("  --list            list java / javaw processes and exit");
        Console.WriteLine("  --check           only detect and show the Phoenix process (no injection)");
        Console.WriteLine("  --force           inject even if slinky.dll is already loaded");
        Console.WriteLine("  --no-pause        do not wait for a key at the end");
        Console.WriteLine("  -h, --help        show this help");
    }

    private static bool ParseArgs(string[] args, out string error)
    {
        error = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "-h" || a == "--help") { Usage(); return false; }
            if (a == "--no-pause") { _noPause = true; continue; }
            if (a == "--check") { _checkOnly = true; continue; }
            if (a == "--list") { _listOnly = true; continue; }
            if (a == "--force") { _force = true; continue; }
            if (a == "--dll")
            {
                if (i + 1 >= args.Length) { error = "--dll needs a path"; return false; }
                _explicitDll = args[++i];
                continue;
            }
            if (a == "--name")
            {
                if (i + 1 >= args.Length) { error = "--name needs a value"; return false; }
                _nameFilter = args[++i];
                continue;
            }
            if (a == "--pid")
            {
                if (i + 1 >= args.Length) { error = "--pid needs a number"; return false; }
                int pid;
                if (!int.TryParse(args[++i], out pid) || pid <= 0) { error = "invalid --pid value"; return false; }
                _pidFilter = pid;
                continue;
            }
            if (a.Length > 0 && a[0] == '-') { error = "unknown option: " + a; return false; }
            // Bare positional argument: a .dll path is treated as the DLL.
            if (a.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) { _explicitDll = a; continue; }
            error = "unexpected argument: " + a;
            return false;
        }
        return true;
    }

    private static bool IsJavaName(string name)
    {
        return string.Equals(name, "javaw", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "javaw.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "java", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "java.exe", StringComparison.OrdinalIgnoreCase);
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
        catch
        {
            // WMI unavailable: fall through to the plain process list.
        }

        // Fallback / supplement: plain process list (may miss command lines).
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
        catch
        {
        }

        foreach (ProcInfo p in list)
        {
            try
            {
                Process gp = Process.GetProcessById(p.Pid);
                gp.Refresh();
                p.HasWindow = gp.MainWindowHandle != IntPtr.Zero;
                p.WindowTitle = gp.MainWindowTitle ?? "";
                try { p.Started = gp.StartTime; } catch { p.Started = DateTime.MinValue; }
            }
            catch
            {
                p.HasWindow = false;
                p.WindowTitle = "";
                p.Started = DateTime.MinValue;
            }

            string cl = (p.CommandLine ?? "").ToLowerInvariant();
            string exe = (p.ExePath ?? "").ToLowerInvariant();
            p.IsMinecraft = cl.Contains("net.minecraft.client.main.main") || cl.Contains("client.jar") || cl.Contains("minecraft");
            p.IsPhoenix = cl.Contains("phoenix") || exe.Contains("phoenix");
        }

        list.Sort(delegate(ProcInfo a, ProcInfo b)
        {
            if (a.IsPhoenix != b.IsPhoenix) return a.IsPhoenix ? -1 : 1;
            if (a.HasWindow != b.HasWindow) return a.HasWindow ? -1 : 1;
            return b.Started.CompareTo(a.Started);
        });
        return list;
    }

    private static bool IsPhoenixTarget(ProcInfo p)
    {
        if (p == null) return false;
        if (!IsJavaName(p.Name)) return false;
        // Same idea as the portable launcher: a Java process whose command line /
        // executable path identifies Phoenix and looks like the running game.
        return p.IsPhoenix && (p.IsMinecraft || p.HasWindow);
    }

    private static ProcInfo FindPhoenix(List<ProcInfo> all)
    {
        foreach (ProcInfo p in all)
        {
            if (IsPhoenixTarget(p)) return p;
        }
        // Fallback: any java process with a visible Minecraft window.
        foreach (ProcInfo p in all)
        {
            if (IsJavaName(p.Name) && p.HasWindow && p.IsMinecraft) return p;
        }
        return null;
    }

    private static ProcInfo FindByName(List<ProcInfo> all, string needle)
    {
        string n = needle.ToLowerInvariant();
        foreach (ProcInfo p in all)
        {
            if ((p.Name ?? "").ToLowerInvariant().Contains(n)) return p;
        }
        foreach (ProcInfo p in all)
        {
            if ((p.CommandLine ?? "").ToLowerInvariant().Contains(n)) return p;
        }
        return null;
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

    private static bool Inject(int pid, string dllPath, out string error)
    {
        error = null;
        string fullPath;
        try { fullPath = Path.GetFullPath(dllPath); }
        catch (Exception ex) { error = "bad DLL path: " + ex.Message; return false; }
        if (!File.Exists(fullPath)) { error = "DLL not found: " + fullPath; return false; }

        byte[] bytes = Encoding.Unicode.GetBytes(fullPath + "\0");

        IntPtr h = OpenProcess(PROCESS_ACCESS, false, pid);
        if (h == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 5) error = "OpenProcess access denied (5). Run the injector as Administrator.";
            else error = "OpenProcess failed (" + err + ").";
            return false;
        }

        IntPtr mem = IntPtr.Zero;
        IntPtr thread = IntPtr.Zero;
        try
        {
            mem = VirtualAllocEx(h, IntPtr.Zero, (UIntPtr)(uint)bytes.Length, MEM_COMMIT_RESERVE, PAGE_READWRITE);
            if (mem == IntPtr.Zero)
            {
                error = "VirtualAllocEx failed (" + Marshal.GetLastWin32Error() + ").";
                return false;
            }

            UIntPtr written;
            if (!WriteProcessMemory(h, mem, bytes, (UIntPtr)(uint)bytes.Length, out written))
            {
                error = "WriteProcessMemory failed (" + Marshal.GetLastWin32Error() + ").";
                return false;
            }

            IntPtr kernel32 = GetModuleHandle("kernel32.dll");
            IntPtr loadLibrary = GetProcAddress(kernel32, "LoadLibraryW");
            if (loadLibrary == IntPtr.Zero)
            {
                error = "LoadLibraryW not found in kernel32.dll.";
                return false;
            }

            uint tid;
            thread = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, loadLibrary, mem, 0, out tid);
            if (thread == IntPtr.Zero)
            {
                error = "CreateRemoteThread failed (" + Marshal.GetLastWin32Error() + ").";
                return false;
            }

            uint wait = WaitForSingleObject(thread, 30000);
            if (wait != 0)
            {
                error = "LoadLibraryW thread did not finish within 30 seconds.";
                return false;
            }

            IntPtr code;
            if (!GetExitCodeThread(thread, out code))
            {
                error = "GetExitCodeThread failed (" + Marshal.GetLastWin32Error() + ").";
                return false;
            }
            if (code == IntPtr.Zero)
            {
                error = "LoadLibraryW returned NULL in the target process (wrong architecture or DLL init failed).";
                return false;
            }
            return true;
        }
        finally
        {
            if (thread != IntPtr.Zero) CloseHandle(thread);
            if (mem != IntPtr.Zero) VirtualFreeEx(h, mem, UIntPtr.Zero, MEM_RELEASE);
            CloseHandle(h);
        }
    }

    private static string ResolveDll()
    {
        if (!string.IsNullOrEmpty(_explicitDll)) return _explicitDll;

        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        string[] candidates = new string[]
        {
            Path.Combine(exeDir, "slinky.dll"),
            Path.Combine(Environment.CurrentDirectory, "slinky.dll"),
            Path.GetFullPath(Path.Combine(exeDir, "..", "dist", "SlinkyPhoenix", "slinky.dll")),
            Path.GetFullPath(Path.Combine(exeDir, "..", "build", "slinky.dll"))
        };
        foreach (string c in candidates)
        {
            if (File.Exists(c)) return c;
        }
        return candidates[0];
    }

    private static int Main(string[] args)
    {
        try { Console.Title = "Phoenix Injector - OpenSlinky"; } catch { }

        string parseError;
        if (!ParseArgs(args, out parseError))
        {
            if (parseError != null) Fail(parseError);
            Pause();
            return parseError == null ? 0 : 1;
        }

        List<ProcInfo> javaProcs = ListJavaProcesses();

        if (_listOnly)
        {
            if (javaProcs.Count == 0) { Warn("No java.exe / javaw.exe process is running."); Pause(); return 0; }
            foreach (ProcInfo p in javaProcs)
            {
                string tag = p.IsPhoenix ? "[PHOENIX]" : (p.IsMinecraft ? "[MC]" : "[java]");
                Console.WriteLine("{0} PID {1}  {2}  window={3}", tag, p.Pid, p.Name, p.HasWindow ? "yes" : "no");
                if (!string.IsNullOrEmpty(p.CommandLine)) Console.WriteLine("    " + p.CommandLine);
            }
            Pause();
            return 0;
        }

        ProcInfo target = null;
        if (_pidFilter > 0)
        {
            try
            {
                Process gp = Process.GetProcessById(_pidFilter);
                target = new ProcInfo();
                target.Pid = _pidFilter;
                target.Name = gp.ProcessName + ".exe";
                target.CommandLine = "";
                foreach (ProcInfo p in javaProcs) { if (p.Pid == _pidFilter) { target = p; break; } }
            }
            catch
            {
                Fail("No process with PID " + _pidFilter + ".");
                Pause();
                return 1;
            }
        }
        else if (!string.IsNullOrEmpty(_nameFilter))
        {
            target = FindByName(javaProcs, _nameFilter);
            if (target == null) { Fail("No java/javaw process matches '" + _nameFilter + "'."); Pause(); return 1; }
        }
        else
        {
            target = FindPhoenix(javaProcs);
            if (target == null)
            {
                Fail("Phoenix game process not found. Start Phoenix 1.8.9 first, then run this injector again.");
                if (javaProcs.Count > 0)
                {
                    Warn("Running java processes: " + javaProcs.Count + " (use --list for details, or --pid <pid>).");
                }
                Pause();
                return 1;
            }
        }

        Ok("Phoenix process found: PID " + target.Pid + " (" + target.Name + ")"
            + (target.HasWindow ? ", window: " + target.WindowTitle : ""));
        if (!string.IsNullOrEmpty(target.CommandLine)) Step("cmdline: " + target.CommandLine);

        if (_checkOnly)
        {
            Ok("Check only: target detected, nothing injected.");
            Pause();
            return 0;
        }

        string dllPath = ResolveDll();
        if (!File.Exists(dllPath))
        {
            Fail("slinky.dll not found: " + Path.GetFullPath(dllPath));
            Warn("Put slinky.dll beside PhoenixInjector.exe or pass --dll <path>.");
            Pause();
            return 1;
        }
        Step("DLL: " + Path.GetFullPath(dllPath));

        string dllName = Path.GetFileName(dllPath);
        if (IsModuleLoaded(target.Pid, dllName) && !_force)
        {
            Warn(dllName + " is already loaded in PID " + target.Pid + ". Nothing to do (use --force to reload).");
            Pause();
            return 0;
        }

        // Fresh log for this run (client writes %TEMP%\slinky.log).
        try
        {
            string log = Path.Combine(Path.GetTempPath(), "slinky.log");
            if (File.Exists(log)) File.Delete(log);
        }
        catch { }

        Step("Injecting into PID " + target.Pid + " ...");
        string error;
        bool ok = Inject(target.Pid, dllPath, out error);
        if (!ok)
        {
            Fail("Injection failed: " + error);
            Pause();
            return 1;
        }

        Thread.Sleep(700);
        if (IsModuleLoaded(target.Pid, dllName))
        {
            Ok("Injected successfully into PID " + target.Pid + ". Slinky is loading in the game.");
        }
        else
        {
            Warn("LoadLibraryW returned success but " + dllName + " is not in the module list yet (it may have unloaded or failed at startup). Check %TEMP%\\slinky.log.");
        }

        Thread.Sleep(1200);
        try
        {
            string log = Path.Combine(Path.GetTempPath(), "slinky.log");
            if (File.Exists(log))
            {
                int shown = 0;
                foreach (string line in File.ReadLines(log))
                {
                    if (line.IndexOf("installed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        line.IndexOf("failed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        line.IndexOf("phx", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        Console.WriteLine("    " + line);
                        if (++shown >= 6) break;
                    }
                }
            }
        }
        catch { }

        Pause();
        return 0;
    }

    private static void Pause()
    {
        if (_noPause) return;
        try
        {
            if (Console.IsInputRedirected) return;
            Console.WriteLine();
            Console.Write("Press any key to exit...");
            Console.ReadKey(true);
            Console.WriteLine();
        }
        catch { }
    }
}
