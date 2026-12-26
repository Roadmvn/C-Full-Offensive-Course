[Français](../../fr/setup/linux.md) · **English**

# Linux setup: GCC or Clang

If `gcc --version` or `clang --version` already works, skip to the build. The commands below install GCC and the basic tools. Use only the block for your distribution.

Git is required to clone the course repository. If you use Git, check `git --version` and see the [Git downloads](https://git-scm.com/downloads/) if needed. The ZIP archive works without Git.

## 1. Install the tools

**Ubuntu or Debian:**

```bash
sudo apt update
sudo apt install build-essential
```

**Fedora:**

```bash
sudo dnf install gcc glibc-devel
```

**Arch Linux:**

```bash
sudo pacman -Syu --needed base-devel
```

These commands change system packages and may ask for your administrator password. Do not combine commands from different distributions.

## 2. Check the compiler

```bash
gcc --version
```

You should see the GCC version. If you already use Clang, check `clang --version` instead. One compiler is enough.

## 3. Verify the first build

From the repository root, compile with either GCC:

```bash
cd 01-c-fundamentals
gcc -std=c11 -Wall -Wextra lessons/01-hello-world.c -o hello-world && ./hello-world
```

or Clang:

```bash
cd 01-c-fundamentals
clang -std=c11 -Wall -Wextra lessons/01-hello-world.c -o hello-world && ./hello-world
```

The expected program output is `Hello, World!`. Return to the [first program](../start-here.md#3-workshop) at step 3. Stay in `01-c-fundamentals`, you are already there.

## Cleanup or uninstall

Remove the generated program from `01-c-fundamentals`:

```bash
rm hello-world
```

If you later uninstall packages, use the same distribution package manager and remove only packages that you installed solely for this course. Development groups such as `build-essential` or `base-devel` may be shared by other projects, so review package-manager history and dependencies before removing them.

[Course home](../README.md) · [Lab safety](../safety/lab-safety.md)
