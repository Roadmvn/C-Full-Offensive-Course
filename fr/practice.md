**Français** · [English](../en/practice.md) · [Premier programme](start-here.md)

# Construire une billetterie de cinéma

Une place coûte 8 €. À partir de trois places, **chaque** place coûte 6 €. Votre programme doit imprimer un ticket par place et le montant à payer. Pour trois places, vous obtiendrez ceci.

```text
Cinema
Ticket 1
Ticket 2
Ticket 3
3 x 6 = 18
```

Continuez dans le fichier `atelier.c` du [premier programme](start-here.md#3-atelier). Restez dans `01-c-fundamentals`. À chaque étape, **prévoyez la sortie, enregistrez, recompilez puis comparez**. Les liens vers les leçons ouvrent des exemples plus longs à consulter au besoin.

<details>
<summary>Retrouver la commande de compilation</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 atelier.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra atelier.c -o program && ./program
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra atelier.c -o program && ./program
```

Pour exécuter un exemple à part, remplacez `atelier.c` par son chemin, par exemple `lessons/02-variables.c`. Rétablissez `atelier.c` quand vous revenez à votre projet.

</details>

## 2. Calculer le total

Une variable donne un nom à une valeur. Dans `int tickets = 2;`, le type `int` indique un entier, `tickets` est le nom et `2` la valeur initiale. Le symbole `*` multiplie deux nombres.

1. Dans `main`, avant le premier affichage, déclarez `int tickets = 2;` puis `int price = 8;`.
2. Gardez la ligne qui affiche `Cinema`. Remplacez celle de `Ticket 1` par l’instruction suivante.

```c
printf("%d x %d = %d\n", tickets, price, tickets * price);
```

Chaque `%d` reçoit un entier dans l’ordre des expressions après les guillemets. Le `x` est du texte imprimé. Quel symbole réalise le calcul ?

**Vérifiez** que la dernière ligne est `2 x 8 = 16`. Changez uniquement la quantité à trois et contrôlez que le total passe à `24`. La réduction arrive à l’étape suivante.

[Leçon 2 · Variables et types](../01-c-fundamentals/lessons/02-variables.c) — repérez aussi `float` pour une mesure décimale et `char` pour une lettre comme `'A'`. Observez les formats d’affichage `%.2f` et `%c`.

## 3. Appliquer un tarif

Le prix de départ reste 8. Après les deux déclarations, ajoutez une condition qui met `price` à 6 quand `tickets >= 3`. L’instruction dans le bloc `if` ne s’exécute que si le test est vrai. Un éventuel `else` couvre le cas contraire.

<details>
<summary>Indice si vous ne savez pas placer les accolades</summary>

```c
if (tickets >= 3) {
    price = 6;
}
```

`=` affecte une valeur, `==` teste une égalité. Avec une égalité à trois, quatre places ne bénéficieraient plus de la réduction.

Pour exécuter un exemple à part, remplacez `atelier.c` par son chemin, par exemple `lessons/02-variables.c`. Rétablissez `atelier.c` quand vous revenez à votre projet.

</details>

Testez les trois lignes du tableau en changeant uniquement la valeur de départ de `tickets`.

| Places | Dernière ligne attendue | Ce que le test vérifie |
|---:|---|---|
| 2 | `2 x 8 = 16` | Prix normal |
| 3 | `3 x 6 = 18` | Seuil inclus |
| 4 | `4 x 6 = 24` | Remise sur toutes les places |

[Leçon 3 · Conditions](../01-c-fundamentals/lessons/03-if-else.c) — cherchez pourquoi les notes 79 et 80 ne donnent pas la même lettre.

## 4. Numéroter les tickets

Entre le titre et le total, imprimez une ligne par place. Écrire trois appels à la main obligerait à changer le code à chaque commande. Une boucle `for` fait avancer un compteur.

```c
for (int i = 1; i <= tickets; i++) {
    printf("Ticket %d\n", i);
}
```

Le compteur `i` commence à 1. Avant chaque tour, le programme vérifie `i <= tickets`. Après l’affichage, `i++` ajoute un. Pour trois places, le prochain test échoue quand le compteur vaut 4.

**Expérience.** Remplacez `<=` par `<` et demandez une seule place. Le ticket disparaît car `1 < 1` est faux. Rétablissez la borne inclusive et vérifiez qu’avec zéro place il ne reste que le titre et `0 x 8 = 0`.

[Leçon 4 · Boucles](../01-c-fundamentals/lessons/04-loops.c) — comparez avec `while`, qui répète un bloc tant que sa condition reste vraie. Interrompez une boucle qui ne s’arrête plus avec **Ctrl+C**.

## 5. Isoler le calcul du prix

Donnez un nom à la règle de réduction pour pouvoir la réutiliser.

1. Au-dessus de `main`, définissez `int unit_price(int count)` suivi d’un bloc entre accolades. Le premier `int` annonce le type du résultat. Le paramètre `count` reçoit une copie de la quantité au moment de l’appel.
2. Dans cette fonction, renvoyez 6 avec `return 6;` si la quantité atteint le seuil. Dans les autres cas, renvoyez 8. Un `return` termine immédiatement l’appel.
3. Dans `main`, remplacez l’ancienne déclaration du prix et le bloc de réduction par `int price = unit_price(tickets);`. Laissez l’affichage et la boucle en place.

**Contrôlez** les quantités 2, 3 et 4. Les résultats doivent rester identiques. Pour finir, passez le tarif réduit à 5 à un seul endroit. Trois places coûtent maintenant 15 et deux places coûtent toujours 16. Rétablissez ensuite le tarif de 6.

[Leçon 5 · Fonctions](../01-c-fundamentals/lessons/05-functions.c) — comparez une fonction qui renvoie un nombre et une fonction `void` qui affiche du texte sans renvoyer de valeur.

<details>
<summary>Après votre essai, comparer avec le corrigé</summary>

Ouvrez [la billetterie complète](../01-c-fundamentals/solutions/tickets.c). Repérez où le programme détermine le tarif et où il l’utilise. Si les billets sont corrects mais le total est faux, vérifiez les trois expressions du dernier affichage.

Pour exécuter un exemple à part, remplacez `atelier.c` par son chemin, par exemple `lessons/02-variables.c`. Rétablissez `atelier.c` quand vous revenez à votre projet.

</details>

**Suite** · [Calculatrice, FizzBuzz et première chaîne de caractères](exercises.md)
