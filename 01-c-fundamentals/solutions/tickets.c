#include <stdio.h>

/* FR  Le tarif reduit vaut pour chaque ticket a partir de trois places.
 * EN  The group rate applies to every ticket when buying three or more.
 */
int unit_price(int count)
{
    if (count >= 3) {
        return 6;
    }
    return 8;
}

int main(void)
{
    int tickets = 3;
    int price = unit_price(tickets);

    printf("Cinema\n");
    for (int i = 1; i <= tickets; i++) {
        printf("Ticket %d\n", i);
    }
    printf("%d x %d = %d\n", tickets, price, tickets * price);
    return 0;
}
