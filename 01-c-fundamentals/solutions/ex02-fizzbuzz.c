#include <stdio.h>

void fizzbuzz(int limit)
{
    for (int i = 1; i <= limit; i++)
    {
        // FR : Tester les multiples communs en premier, sinon 15 donne Fizz.
        // EN: Check common multiples first, or 15 would print Fizz.
        if (i % 3 == 0 && i % 5 == 0)
        {
            printf("FizzBuzz\n");
        }
        else if (i % 3 == 0)
        {
            printf("Fizz\n");
        }
        else if (i % 5 == 0)
        {
            printf("Buzz\n");
        }
        else
        {
            printf("%d\n", i);
        }
    }
}

int main(void)
{
    fizzbuzz(20);
    return 0;
}
