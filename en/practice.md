[Français](../fr/practice.md) · **English** · [First program](start-here.md)

# Build a movie ticket office

One ticket costs €8. When someone buys three or more, **every** ticket costs €6. Your program should print one ticket per seat and the amount due. Here is what a customer buying three tickets should see.

```text
Cinema
Ticket 1
Ticket 2
Ticket 3
3 x 6 = 18
```

Keep working in `atelier.c` from your [first program](start-here.md#3-workshop). Stay in `01-c-fundamentals`. At each step, **predict the output, save, rebuild and compare**. The lesson links open longer examples for reference.

<details>
<summary>Show the build command</summary>

**Windows · Developer Command Prompt**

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

To run a separate example, replace `atelier.c` with its path, such as `lessons/02-variables.c`. Switch back to `atelier.c` when you return to your project.

</details>

## 2. Calculate the total

A variable gives a value a name. In `int tickets = 2;`, the type `int` means an integer, `tickets` is its name and `2` is its initial value. The `*` operator multiplies two numbers.

1. In `main`, before the first print statement, declare `int tickets = 2;` followed by `int price = 8;`.
2. Keep the line that prints `Cinema`. Replace the line that prints `Ticket 1` with this statement.

```c
printf("%d x %d = %d\n", tickets, price, tickets * price);
```

Each `%d` takes an integer from the expressions after the quotes, in order. The `x` is printed as text. Which symbol performs the calculation?

**Check** that the last line is `2 x 8 = 16`. Change just the quantity to three and check that the total rises to `24`. You will add the discount next.

[Lesson 2 · Variables and types](../01-c-fundamentals/lessons/02-variables.c) — also look for `float` for a decimal measurement and `char` for a letter such as `'A'`. Notice the print formats `%.2f` and `%c`.

## 3. Apply a discount

The initial price stays at 8. After the two declarations, add a condition that sets `price` to 6 when `tickets >= 3`. The statement inside the `if` block runs only when the test is true. An optional `else` covers the other case.

<details>
<summary>Hint if you need help placing the braces</summary>

```c
if (tickets >= 3) {
    price = 6;
}
```

`=` assigns a value, while `==` tests for equality. If you tested for exactly three, customers buying four tickets would lose the discount.

To run a separate example, replace `atelier.c` with its path, such as `lessons/02-variables.c`. Switch back to `atelier.c` when you return to your project.

</details>

Try all three rows by changing only the starting value of `tickets`.

| Tickets | Expected last line | What the test checks |
|---:|---|---|
| 2 | `2 x 8 = 16` | Regular price |
| 3 | `3 x 6 = 18` | Threshold included |
| 4 | `4 x 6 = 24` | Discount on every ticket |

[Lesson 3 · Conditions](../01-c-fundamentals/lessons/03-if-else.c) — find out why grades 79 and 80 produce different letters.

## 4. Number the tickets

Between the heading and the total, print one line per ticket. Writing three calls by hand would mean editing the code for each order. A `for` loop advances a counter.

```c
for (int i = 1; i <= tickets; i++) {
    printf("Ticket %d\n", i);
}
```

The counter `i` starts at 1. Before each iteration, the program checks `i <= tickets`. After printing, `i++` adds one. For three tickets, the next test fails when the counter reaches 4.

**Experiment.** Change `<=` to `<` and order a single ticket. It disappears because `1 < 1` is false. Restore the inclusive bound and check that zero tickets leave only the heading and `0 x 8 = 0`.

[Lesson 4 · Loops](../01-c-fundamentals/lessons/04-loops.c) — compare with `while`, which repeats a block as long as its condition stays true. Press **Ctrl+C** to interrupt a loop that never stops.

## 5. Give the price calculation its own function

Name the discount rule so that you can reuse it.

1. Above `main`, define `int unit_price(int count)` followed by a block in braces. The first `int` gives the result type. The parameter `count` receives a copy of the quantity when you call the function.
2. Inside this function, use `return 6;` when the quantity reaches the threshold. Otherwise return 8. A `return` immediately ends the call.
3. In `main`, replace the old price declaration and discount block with `int price = unit_price(tickets);`. Leave the printing and loop in place.

**Check** quantities 2, 3 and 4. The results should stay the same. Finally, change the discount price to 5 in one place. Three tickets should now cost 15 and two should still cost 16. Restore the discount price to 6.

[Lesson 5 · Functions](../01-c-fundamentals/lessons/05-functions.c) — compare a function that returns a number with a `void` function that prints text without returning a value.

<details>
<summary>After your attempt, compare with the solution</summary>

Open the [complete ticket program](../01-c-fundamentals/solutions/tickets.c). Locate where the program decides the price and where it uses it. If the tickets look right but the total is wrong, check the three expressions in the last print statement.

To run a separate example, replace `atelier.c` with its path, such as `lessons/02-variables.c`. Switch back to `atelier.c` when you return to your project.

</details>

**Next** · [Calculator, FizzBuzz and your first string](exercises.md)
