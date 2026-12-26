/* FR : Lire et modifier une chaine ASCII.
 * EN : Read and change an ASCII string.
 */
#include <stdio.h>

/* FR : text[] donne acces au tableau de main. Ne change pas la fin de chaine.
 * EN : text[] gives access to the array in main. Leave the terminator intact.
 */
void change_first(char text[])
{
    if (text[0] != '\0') {
        text[0] = 'M';
    }
}

int main(void)
{
    /* FR : Tableau modifiable de cinq cases. La premiere porte l'indice 0.
     * EN : A writable array of five cells. The first index is 0.
     *
     *      0    1    2    3    4
     *     'C'  'O'  'D'  'E'  '\0'
     */
    char word[] = "CODE";

    /* FR : %s affiche le texte jusqu'au premier '\0', sans l'afficher.
     * EN : %s prints the text up to, but excluding, the first '\0'.
     */
    printf("[%s]\n", word);

    /* FR : size_t sert a compter les cases. %zu affiche ce nombre.
     * EN : Use size_t to count cells. %zu prints that number.
     */
    size_t i = 0;
    while (word[i] != '\0') {
        printf("%zu %c\n", i, word[i]);
        i++;
    }
    printf("length = %zu\n", i);

    /* FR : La modification reste visible apres l'appel.
     * EN : The change is still visible after the call.
     */
    change_first(word);
    printf("[%s]\n", word);
    return 0;
}
