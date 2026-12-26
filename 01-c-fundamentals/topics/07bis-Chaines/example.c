/* FR  Imprimer un ticket avec le titre saisi au clavier.
 * EN  Print a ticket with the movie title typed at the keyboard.
 *     ../../../fr/exercises.md | ../../../en/exercises.md
 */
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* FR  40 octets de titre, un retour a la ligne et le '\0' final.
     * EN  40 title bytes, one newline and the final '\0'.
     */
    enum { MAX_TITLE = 40 };
    char title[MAX_TITLE + 2];

    puts("Film?");
    if (fgets(title, sizeof title, stdin) == NULL) {
        puts("No input");
        return 1;
    }

    /* FR  Chercher la premiere fin de ligne ou, a defaut, la fin du texte.
     * EN  Locate the first line break, or the end of the text if none.
     */
    size_t length = strcspn(title, "\r\n");
    if (length == 0 || length > MAX_TITLE) {
        puts("Expected 1-40 bytes");
        return 1;
    }
    title[length] = '\0';

    printf("Ticket [%s]\n", title);
    printf("Bytes = %zu\n", length);
    return 0;
}
