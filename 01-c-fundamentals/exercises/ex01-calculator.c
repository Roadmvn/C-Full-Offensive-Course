/* FR: ../../fr/exercises.md | EN: ../../en/exercises.md */
#include <stdio.h>

void calculate(int a, char op, int b)
{
    printf("%d %c %d = ", a, op, b);

    // FR : Remplace le printf ci-dessous. Affiche le resultat de +, - ou *
    // en entier, celui de / avec %.2f. Termine chaque ligne par \n.
    // Affiche ERROR si le diviseur est nul ou si l'operateur est inconnu.
    // EN: Replace the printf below. Print an integer for +, - or * and
    // use %.2f for /. End each line with \n.
    // Print ERROR for a zero divisor or an unknown operator.
    printf("TODO\n");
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
