**Français** · [English](../en/exercises.md) · [Billetterie](practice.md)

# Trois exercices pour écrire vos propres fonctions

Restez dans `01-c-fundamentals`. Ouvrez chaque fichier du dossier `exercises` dans votre éditeur. La fonction `main` fournie appelle la vôtre avec les valeurs de test. Laissez ces appels en place pendant les tests.

**Comment vérifier votre travail.** Ouvrez « Compiler et comparer » sous l’exercice et lancez la commande de votre compilateur. Essayez-la une fois **avant** de modifier le fichier. Le programme compile mais la comparaison échoue volontairement. La commande écrit votre sortie dans `actual.txt` et la compare au modèle du dossier `expected`. Elle remplace cette sortie à chaque essai.

- Sous Windows, `fc` affiche d’abord la référence puis votre résultat. Son message « aucune différence » valide la sortie.
- Sous Linux et macOS, `diff` marque la ligne attendue avec `-` et la vôtre avec `+`. `OK` signifie que tout correspond.
- Si le compilateur signale une erreur, la comparaison ne démarre pas. Corrigez le premier diagnostic et relancez la commande complète. Si une boucle tourne sans fin, pressez **Ctrl+C**.

## 1. Une calculatrice qui sait refuser un calcul

Dans [ex01-calculator.c](../01-c-fundamentals/exercises/ex01-calculator.c), `calculate` reçoit deux entiers et un caractère entre eux. L’appel `calculate(10, '+', 3);` fournit les valeurs de `a`, `op` et `b` dans cet ordre. Le premier affichage écrit déjà le début de la ligne.

1. Remplacez la ligne qui affiche `TODO`. Commencez par tester `op == '+'` et afficher la somme. Ajoutez la soustraction et la multiplication avec `else if`.
2. Traitez la division seulement quand `op == '/' && b != 0`. Les deux conditions doivent être vraies. Si le diviseur vaut zéro ou si le symbole est inconnu, affichez `ERROR`.
3. Terminez chaque réponse par `\n`. Comparez vos six lignes à la [sortie attendue](../01-c-fundamentals/expected/ex01-calculator.txt).

```text
10 + 3 = 13
3 - 10 = -7
4 * 5 = 20
10 / 3 = 3.33
10 / 0 = ERROR
7 ? 2 = ERROR
```

<details>
<summary>Pourquoi la division donne-t-elle 3 au lieu de 3.33 ?</summary>

Avec deux entiers, `10 / 3` donne 3. Le type `double` permet de conserver une partie fractionnaire. Convertissez le premier nombre **avant** la division avec `(double)a / b`, puis affichez le résultat avec `%.2f` pour obtenir deux décimales.

</details>

<details>
<summary>Compiler et comparer · ex01-calculator</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex01-calculator.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex01-calculator.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex01-calculator.c -o program && ./program > actual.txt && diff -u expected/ex01-calculator.txt actual.txt && echo OK
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex01-calculator.c -o program && ./program > actual.txt && diff -u expected/ex01-calculator.txt actual.txt && echo OK
```

</details>

## 2. FizzBuzz sans oublier 15

Dans [ex02-fizzbuzz.c](../01-c-fundamentals/exercises/ex02-fizzbuzz.c), remplacez l’affichage provisoire par une boucle allant de 1 à `limit` inclus. Commencez par afficher les nombres, puis remplacez certains d’entre eux. Imprimez exactement une ligne par tour.

| Cas | Afficher | Exemple |
|---|---|---|
| Multiple de 3 et de 5 | `FizzBuzz` | 15 |
| Multiple de 3 seulement | `Fizz` | 9 |
| Multiple de 5 seulement | `Buzz` | 20 |
| Autre | Le nombre | 7 |

L’opérateur `%` donne le reste de la division entière. Ainsi `10 % 3` vaut 1 et `12 % 3` vaut 0. Testez la divisibilité par 3 avec `i % 3 == 0`. Vérifiez les [20 lignes attendues](../01-c-fundamentals/expected/ex02-fizzbuzz.txt).

<details>
<summary>La ligne 15 affiche seulement Fizz</summary>

Une chaîne de conditions s’arrête à la première branche vraie. Testez le cas commun en premier avec `&&`, puis les cas simples, et terminez par `else`.

</details>

<details>
<summary>Compiler et comparer · ex02-fizzbuzz</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex02-fizzbuzz.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex02-fizzbuzz.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex02-fizzbuzz.c -o program && ./program > actual.txt && diff -u expected/ex02-fizzbuzz.txt actual.txt && echo OK
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex02-fizzbuzz.c -o program && ./program > actual.txt && diff -u expected/ex02-fizzbuzz.txt actual.txt && echo OK
```

</details>

## 3. Lire puis inverser un mot

### Leçon 6 · Une case par caractère

Ouvrez [06-strings.c](../01-c-fundamentals/lessons/06-strings.c). La déclaration `char word[] = "CODE";` crée un tableau modifiable de cinq cases. Le premier indice est zéro. Le caractère spécial `'\0'` repère la fin du texte et ne fait pas partie des quatre lettres.

| Indice | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| Contenu | C | O | D | E | `'\0'` |

La boucle `while` parcourt les lettres jusqu’à cette marque. `size_t` est un type entier non signé adapté aux tailles. `%zu` affiche cette taille et `%s` affiche la chaîne. La fonction `change_first` reçoit le tableau et en modifie la première case si le mot contient une lettre.

Choisissez la commande de votre compilateur.

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 lessons\06-strings.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra lessons/06-strings.c -o program && ./program
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra lessons/06-strings.c -o program && ./program
```

Vous devez voir les indices 0 à 3, puis `length = 4` et `[MODE]`. Prévoyez le résultat pour `"BALLE"` puis pour `""`. Essayez dans l’exemple et rétablissez le mot initial. Vous devez obtenir `[MALLE]` puis `[]`, sans lire au-delà de la fin.

### À vous de jouer

Dans [ex03-string-reverse.c](../01-c-fundamentals/exercises/ex03-string-reverse.c), remplacez `(void)text;` dans `reverse`. Cette ligne indique simplement que le paramètre reste inutilisé pour l’instant.

1. Comptez les lettres avant `'\0'`. Travaillez ici sur du texte ASCII, une lettre par octet.
2. Échangez la première lettre et la dernière, puis la deuxième et l’avant-dernière. Stockez la première dans une variable temporaire de type `char` avant de l’écraser. Laissez la marque de fin en place.
3. Arrêtez-vous au milieu. Sur `HELLO`, les échanges des cases 0 et 4, puis 1 et 3 donnent `OELLH` puis `OLLEH`. Aucun échange pour une lettre ou un mot vide.

<details>
<summary>Comment éviter de calculer un indice négatif pour le mot vide ?</summary>

Faites `length / 2` échanges. **Dans** la boucle seulement, calculez l’indice de droite par `length - 1 - left`. Si la longueur vaut zéro, la boucle ne commence jamais.

</details>

Les crochets rendent le cas vide visible dans les [quatre résultats attendus](../01-c-fundamentals/expected/ex03-string-reverse.txt).

```text
[OLLEH]
[TAHC]
[A]
[]
```

<details>
<summary>Compiler et comparer · ex03-string-reverse</summary>

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 exercises\ex03-string-reverse.c /Fe:program.exe && program.exe > actual.txt && fc /n expected\ex03-string-reverse.txt actual.txt
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra exercises/ex03-string-reverse.c -o program && ./program > actual.txt && diff -u expected/ex03-string-reverse.txt actual.txt && echo OK
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra exercises/ex03-string-reverse.c -o program && ./program > actual.txt && diff -u expected/ex03-string-reverse.txt actual.txt && echo OK
```

</details>

<details>
<summary>Corrigés à consulter après vos essais</summary>

[Calculatrice](../01-c-fundamentals/solutions/ex01-calculator.c) · [FizzBuzz](../01-c-fundamentals/solutions/ex02-fizzbuzz.c) · [Inversion](../01-c-fundamentals/solutions/ex03-string-reverse.c)

Comparez d’abord le premier cas qui échoue. Expliquez l’écart, fermez le corrigé puis refaites la modification vous-même.

</details>

## Bonus · Lire le titre du film au clavier

Jusqu’ici, vous changiez les valeurs dans le code. Avec [cet exemple de saisie](../01-c-fundamentals/topics/07bis-Chaines/example.c), vous pouvez changer le titre à chaque exécution.

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 topics\07bis-Chaines\example.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra topics/07bis-Chaines/example.c -o program && ./program
```

**Linux / macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra topics/07bis-Chaines/example.c -o program && ./program
```

Au message `Film?`, tapez `La Lune` et appuyez sur Entrée. Vous devez voir `Ticket [La Lune]` et `Bytes = 7`. L’espace compte. Relancez avec `program.exe` sous Windows ou `./program` ailleurs. Cette fois, appuyez directement sur Entrée. Pourquoi le programme refuse-t-il d’imprimer le ticket ?

La fonction `fgets` lit la ligne en respectant la capacité du tableau donnée par `sizeof title`. La fonction `strcspn` compte les octets qui précèdent la fin de ligne. Le tableau réserve 40 octets pour le titre, une case pour le saut de ligne et une pour `'\0'`. Une lettre accentuée peut occuper plusieurs octets.

**Pour finir**, passez à [l’auto-évaluation](../01-c-fundamentals/CHECKPOINT.md).
