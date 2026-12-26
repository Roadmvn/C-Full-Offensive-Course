/* FR : Inverser une chaine ASCII sur place.
 * EN : Reverse an ASCII string in place.
 */
#include <stdio.h>

void reverse(char text[])
{
    /* FR : Le premier '\0' marque la fin. Il ne compte pas comme une lettre.
     * EN : The first '\0' marks the end. It does not count as a letter.
     */
    size_t length = 0;
    while (text[length] != '\0') {
        length++;
    }

    /* FR : Echange chaque paire une seule fois. Aucun tour pour "" ou "A".
     * EN : Swap each pair just once. No iterations for "" or "A".
     */
    for (size_t left = 0; left < length / 2; left++) {
        size_t right = length - 1 - left;
        char saved = text[left];
        text[left] = text[right];
        text[right] = saved;
    }
}

int main(void)
{
    char odd[] = "HELLO";
    char even[] = "CHAT";
    char single[] = "A";
    char empty[] = "";

    reverse(odd);
    printf("[%s]\n", odd);
    reverse(even);
    printf("[%s]\n", even);
    reverse(single);
    printf("[%s]\n", single);
    reverse(empty);
    printf("[%s]\n", empty);
    return 0;
}
