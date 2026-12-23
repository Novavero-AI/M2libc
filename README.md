This is Novavero's fork of [M2libc](https://github.com/oriansj/M2libc). It adds
an x86 Windows target, `x86/windows/`, with a heap for Windows in `stdlib.c`,
and two fixes: `fseek` returns 0 on success, and armv7l's `close`, `unlink` and
`chroot` pass the kernel their argument.

[nova-pkgs](https://github.com/Novavero-AI/nova-pkgs) builds its Windows
toolchain from commits of the `main` branch. Report a problem with the fork in
[nova-pkgs' issues](https://github.com/Novavero-AI/nova-pkgs/issues), and one
with M2libc itself upstream.

Inside is a standard C library for those who need to bootstrap from nothing.
As all of the pieces inside will work with M2-Planet and mescc-tools
