PhoenixInjector (OpenSlinky)
============================

Standalone Windows EXE jo already-running Phoenix 1.8.9 (javaw.exe) process
mein slinky.dll inject karta hai (OpenProcess + VirtualAllocEx + WriteProcessMemory
+ CreateRemoteThread(LoadLibraryW)).

Folder contents
---------------
  PhoenixInjector.exe   ready-to-run injector (x64 .NET Framework 4.x)
  slinky.dll            client DLL (is folder mein latest debug build copy hai)
  PhoenixInjector.cs    source code
  build.cmd             rebuilds PhoenixInjector.exe using Windows' built-in csc.exe
  README.txt            ye file

Usage
-----
1. Phoenix 1.8.9 ko normally launch karein (Phoenix Launcher se ya shortcut se).
2. Game fully load hone ke baad PhoenixInjector.exe double-click karein.
   (Ya terminal se:  PhoenixInjector.exe )
3. Ye khud running Phoenix process dhoondta hai, "slinky.dll" (jo exe ke saath
   hai) inject karta hai aur success/failure dikhata hai.
4. "Press any key to exit" par key dabayen. Game mein Slinky GUI hotkey se open hoga.

Options
-------
  PhoenixInjector.exe --check           sirf detect karke dikhao, inject mat karo
  PhoenixInjector.exe --list            saare java/javaw processes ki list + command line
  PhoenixInjector.exe --pid 1234        kisi specific PID mein inject karo
  PhoenixInjector.exe --name phoenix    process name/command-line substring se target
  PhoenixInjector.exe --dll path.dll    doosri DLL path use karo
  PhoenixInjector.exe --force           slinky.dll already loaded ho to phir bhi LoadLibrary karo
  PhoenixInjector.exe --no-pause        end par key ka wait na karo

Notes
-----
- Agar game different integrity level par ho aur "access denied (5)" aaye to
  PhoenixInjector.exe ko "Run as administrator" karein.
- Ye injector sirf already running process mein inject karta hai; game launch
  karne ke liye project ke portable launcher "Play Phoenix (Slinky).cmd"
  (Run-Phoenix-Slinky.ps1) use karein.
- Dist folder (dist\SlinkyPhoenix) mein bhi PhoenixInjector.exe ki copy rakhi
  gayi hai jo wahan maujood slinky.dll ko use karti hai.
- Rebuild ke liye: build.cmd  (output isi folder mein PhoenixInjector.exe)
