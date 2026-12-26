#include <stdio.h>

void calculate(int a, char op, int b)
{
    printf("%d %c %d = ", a, op, b);

    if (op == '+')
    {
        printf("%d\n", a + b);
    }
    else if (op == '-')
    {
        printf("%d\n", a - b);
    }
    else if (op == '*')
    {
        printf("%d\n", a * b);
    }
    else if (op == '/' && b != 0)
    {
        // FR : Convertir avant de diviser conserve la partie decimale.
        // EN: Convert before dividing to keep the fractional part.
        printf("%.2f\n", (double)a / b);
    }
    else
    {
        printf("ERROR\n");
    }
}

int main(void)
{
    calculate(10, '+', 3);
    calculate(3, '-', 10);
    calculate(4, '*', 5);
    calculate(10, '/', 3);
    calculate(10, '/', 0);
    calculate(7, '?', 2);
    return 0;
}
