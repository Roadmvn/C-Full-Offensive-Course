/* FR: ../../fr/exercises.md | EN: ../../en/exercises.md */
/* FR : Inverse les lettres dans le tableau recu. Garde le '\0' a sa place.
 * EN : Reverse the letters in the given array. Keep the '\0' in place.
 */
#include <stdio.h>

void reverse(char text[])
{
    /* FR : Remplace la ligne ci-dessous par ton code. Laisse main intact.
     * EN : Replace the line below with your code. Leave main unchanged.
     */
    (void)text;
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
