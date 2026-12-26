[Français](../fr/start-here.md) · **English**

# Write your first C program

Your first goal is to print two lines of your own. You can start before studying binary numbers or how a processor works. You need a text editor and a compiler for these local exercises.

## 1. Set up your tools

Use an **editor** to write text. In a **terminal**, type a command and press Enter. A **compiler** turns your text file into a program you can run.

Pick **one** row for the course. If you need a compiler, follow steps 1 and 2 of the corresponding guide, then return here.

| System | Terminal | Check |
|---|---|---|
| [Windows](setup/windows.md) | Developer Command Prompt for Visual Studio | `cl` |
| [Linux](setup/linux.md) | Terminal | `gcc --version` or `clang --version` |
| [macOS](setup/macos.md) | Terminal | `clang --version` |

**Windows with Ubuntu on WSL** — if you already have this environment, open Ubuntu and use the Linux row. You can also type `wsl` in a Windows terminal opened in the course folder, then check `gcc --version`. Stay in that Linux terminal for the remaining steps.

Continue when you see a compiler name and version. If you already printed `Hello, World!` in the setup guide, stay in `01-c-fundamentals` and [start writing](#3-workshop).

## 2. Open the course folder

**Already have the course on disk?** Open a terminal in the folder containing `README.md` and `01-c-fundamentals`. To change folders, type `cd` followed by a space and the path in quotes. On Windows use `cd /d` to change drives as well.

**Starting on GitHub?** At the repository root, choose **Code → Download ZIP**, extract the archive and open the extracted folder. If you already have the files, skip to the command after the box.

<details>
<summary>Alternatively, download the course with Git</summary>

Check that Git is available first.

```bash
git --version
```

If needed, [install Git](https://git-scm.com/downloads/) and reopen the terminal. In a folder you can write to, run the following two commands once.

```bash
git clone https://github.com/Roadmvn/C-Full-Offensive-Course.git
cd C-Full-Offensive-Course
```

</details>

From the course root, enter the module. Skip this command if you are already there.

```bash
cd 01-c-fundamentals
```

Run `dir` on Windows or `ls` on Linux and macOS. You should see `lessons`, `exercises` and `solutions`. Keep this terminal open.

## 3. Workshop

1. In your editor, open the `01-c-fundamentals` folder. Create a plain text file named `atelier.c` next to the `lessons` folder. Check that its name does not end in `.txt`.
2. Open the [starting example](../01-c-fundamentals/lessons/01-hello-world.c) in another tab. Type the lines from `#include` through the closing brace `}` into your file. The comment at the bottom is optional.
3. Save. In the terminal, run **one** of the commands below. The part after `&&` runs the program only if the build succeeded.

**Windows · MSVC**

```batch
cl /nologo /std:c11 /W4 atelier.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra atelier.c -o program && ./program
```

**Linux or macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra atelier.c -o program && ./program
```

The last line should look like this.

```text
Hello, World!
```

## 4. Read and change the program

| In your file | What it does |
|---|---|
| `#include <stdio.h>` | Makes the declaration of `printf` available to the compiler. |
| `int main(void)` | The program starts in this function. It takes no arguments and returns an integer. |
| `{` and `}` | Mark the start and end of a block of instructions. |
| `printf("Hello, World!\n");` | Prints the text in quotes. `\n` starts a new line and `;` ends this statement. |
| `return 0;` | Ends the function and reports success to the system. The zero does not appear on screen. |

**Your turn.** Change the message to `Cinema` and keep the line break. Before `return 0;`, add a second call to `printf` to print `Ticket 1`. Save, recall the previous command with the ↑ key and press Enter.

```text
Cinema
Ticket 1
```

Remove the first `\n`. Predict the result and rebuild. If you see `CinemaTicket 1`, you found what separates the lines. Restore the line break.

## 5. Fix a mistake

Deliberately remove the `;` from the first call, save and rebuild. The compiler may point to **the next line**, where it can no longer make sense of the program. Read the first diagnostic, check the previous line as well, restore the character and rebuild.

- **File missing** — check your folder and the exact name of `atelier.c`.
- **Old message** — save the right file, then repeat the entire command. Running the executable alone uses the previous build.
- **Unknown command** — return to your system guide. On Windows, reopen the developer prompt.

**Can you print both lines and repair the error?** Keep your file and [build a ticket office](practice.md).

To see what the compiler produces, read [From source to execution, in French](../00-prerequisites/lessons/05-code-a-execution.md). Review the [lab safety rules](safety/lab-safety.md) before any hands-on security work.
