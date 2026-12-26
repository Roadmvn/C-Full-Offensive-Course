[Français](../fr/exercises.md) · **English** · [Ticket office](practice.md)

# Three exercises for writing your own functions

Stay in `01-c-fundamentals`. Open each file in the `exercises` folder in your editor. The supplied `main` function calls yours with the test values. Keep these calls in place while testing.

**How to check your work.** Expand “Build and compare” under the exercise and run the command for your compiler. Try it once **before** editing. The starter builds but deliberately fails the comparison. The command writes your output to `actual.txt` and compares it to the sample in the `expected` folder. Each attempt replaces this output.

- On Windows, `fc` shows the reference first and your output second. A “no differences” message means they match.
- On Linux and macOS, `diff` marks an expected line with `-` and your line with `+`. `OK` means everything matches.
- If compilation fails, the comparison does not start. Fix the first diagnostic and run the full command again. If a loop never stops, press **Ctrl+C**.

## 1. A calculator that can reject a calculation

In [ex01-calculator.c](../01-c-fundamentals/exercises/ex01-calculator.c), `calculate` takes two integers with a character between them. The call `calculate(10, '+', 3);` supplies `a`, `op` and `b` in that order. The first print statement already writes the beginning of each line.

1. Replace the line that prints `TODO`. Start by checking `op == '+'` and printing the sum. Add subtraction and multiplication with `else if`.
2. Divide only when `op == '/' && b != 0`. Both conditions must be true. If the divisor is zero or the symbol is unknown, print `ERROR`.
3. End each answer with `\n`. Compare all six lines with the [expected output](../01-c-fundamentals/expected/ex01-calculator.txt).

```text
10 + 3 = 13
3 - 10 = -7
4 * 5 = 20
10 / 3 = 3.33
10 / 0 = ERROR
7 ? 2 = ERROR
```

<details>
<summary>Why does division give 3 instead of 3.33?</summary>

With two integers, `10 / 3` gives 3. The `double` type can represent a fractional part. Convert the first number **before** dividing with `(double)a / b`, then print the result with `%.2f` for two decimal places.

</details>

<details>
<summary>Build and compare · ex01-calculator</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex01-calculator.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex01-calculator.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex01-calculator.c -o program && ./program > actual.txt && diff -u expected/ex01-calculator.txt actual.txt && echo OK
```

**Linux or macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex01-calculator.c -o program && ./program > actual.txt && diff -u expected/ex01-calculator.txt actual.txt && echo OK
```

</details>

## 2. FizzBuzz without missing 15

In [ex02-fizzbuzz.c](../01-c-fundamentals/exercises/ex02-fizzbuzz.c), replace the placeholder print with a loop from 1 through `limit` inclusive. Print numbers first, then replace some of them. Print exactly one line per iteration.

| Case | Print | Example |
|---|---|---|
| Multiple of both 3 and 5 | `FizzBuzz` | 15 |
| Multiple of 3 only | `Fizz` | 9 |
| Multiple of 5 only | `Buzz` | 20 |
| Otherwise | The number | 7 |

The `%` operator gives the remainder of an integer division. For example, `10 % 3` is 1 and `12 % 3` is 0. Check divisibility by 3 with `i % 3 == 0`. Check the [20 expected lines](../01-c-fundamentals/expected/ex02-fizzbuzz.txt).

<details>
<summary>Line 15 only prints Fizz</summary>

A chain of conditions stops at the first true branch. Check for the common multiple first with `&&`, then the individual cases, and finish with `else`.

</details>

<details>
<summary>Build and compare · ex02-fizzbuzz</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex02-fizzbuzz.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex02-fizzbuzz.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex02-fizzbuzz.c -o program && ./program > actual.txt && diff -u expected/ex02-fizzbuzz.txt actual.txt && echo OK
```

**Linux or macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex02-fizzbuzz.c -o program && ./program > actual.txt && diff -u expected/ex02-fizzbuzz.txt actual.txt && echo OK
```

</details>

## 3. Read and reverse a word

### Lesson 6 · One cell per character

Open [06-strings.c](../01-c-fundamentals/lessons/06-strings.c). The declaration `char word[] = "CODE";` creates a writable array of five cells. The first index is zero. The special character `'\0'` marks the end of the text and does not count as one of the four letters.

| Index | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| Value | C | O | D | E | `'\0'` |

The `while` loop visits the letters up to this marker. `size_t` is an unsigned integer type used for sizes. `%zu` prints that size and `%s` prints the string. The function `change_first` receives the array and changes its first cell if there is a letter.

Pick the command for your compiler.

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 lessons\06-strings.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra lessons/06-strings.c -o program && ./program
```

**Linux or macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra lessons/06-strings.c -o program && ./program
```

You should see indices 0 through 3, then `length = 4` and `[MODE]`. Predict the result for `"BALLE"` and then `""`. Try them in the example and restore the original word. You should get `[MALLE]` and then `[]` without reading past the end.

### Your turn

In [ex03-string-reverse.c](../01-c-fundamentals/exercises/ex03-string-reverse.c), replace `(void)text;` inside `reverse`. This line simply indicates that the parameter is unused for now.

1. Count the letters before `'\0'`. Use ASCII text here, one byte per letter.
2. Swap the first and last letters, then the second and next-to-last letters. Save the first in a temporary `char` variable before overwriting it. Keep the end marker in place.
3. Stop in the middle. For `HELLO`, swapping cells 0 and 4, then 1 and 3, gives `OELLH` then `OLLEH`. A single letter or an empty word needs no swaps.

<details>
<summary>How can I avoid computing a negative index for an empty word?</summary>

Make `length / 2` swaps. Compute the right index as `length - 1 - left` only **inside** the loop. With a length of zero, the loop never starts.

</details>

The brackets make the empty case visible in the [four expected results](../01-c-fundamentals/expected/ex03-string-reverse.txt).

```text
[OLLEH]
[TAHC]
[A]
[]
```

<details>
<summary>Build and compare · ex03-string-reverse</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex03-string-reverse.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex03-string-reverse.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex03-string-reverse.c -o program && ./program > actual.txt && diff -u expected/ex03-string-reverse.txt actual.txt && echo OK
```

**Linux or macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex03-string-reverse.c -o program && ./program > actual.txt && diff -u expected/ex03-string-reverse.txt actual.txt && echo OK
```

</details>

<details>
<summary>Solutions to consult after trying</summary>

[Calculator](../01-c-fundamentals/solutions/ex01-calculator.c) · [FizzBuzz](../01-c-fundamentals/solutions/ex02-fizzbuzz.c) · [Reversal](../01-c-fundamentals/solutions/ex03-string-reverse.c)

Compare the first failing case. Explain the difference, close the solution and make the change yourself.

</details>

## Bonus · Read a movie title from the keyboard

Until now you changed values in the source. With [this input example](../01-c-fundamentals/topics/07bis-Chaines/example.c), you can change the title every time the program runs.

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 topics\07bis-Chaines\example.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra topics/07bis-Chaines/example.c -o program && ./program
```

**Linux / macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra topics/07bis-Chaines/example.c -o program && ./program
```

At `Film?`, type `La Lune` and press Enter. You should see `Ticket [La Lune]` and `Bytes = 7`. The space counts. Run `program.exe` on Windows or `./program` elsewhere. This time, press Enter without typing a title. Why does the program refuse to print a ticket?

The function `fgets` reads a line within the array capacity given by `sizeof title`. The function `strcspn` counts bytes before the line break. The array reserves 40 bytes for the title, one cell for the newline and one for `'\0'`. An accented letter may take several bytes.

**To finish**, try the [self-assessment](../01-c-fundamentals/CHECKPOINT.md).
