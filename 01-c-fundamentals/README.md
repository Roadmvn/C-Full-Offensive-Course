# Premiers programmes en C · First C programs

**[Commencer en français](../fr/start-here.md)** · **[Start in English](../en/start-here.md)**

Vous allez construire une billetterie, puis écrire trois fonctions et vérifier leurs résultats. Les six fichiers de `lessons` sont des exemples. Écrivez votre projet dans `atelier.c` et complétez les fichiers de `exercises`.

Build a ticket office, then write three functions and check their output. The six files in `lessons` are examples. Write your project in `atelier.c` and complete the files in `exercises`.

## Parcours · Learning sequence

| Étape / Step | Exemple partagé / Shared example | À essayer / Try it |
|---|---|---|
| 1 | [Affichage · Output](lessons/01-hello-world.c) | [Deux lignes](../fr/start-here.md) · [Two lines](../en/start-here.md) |
| 2 | [Variables](lessons/02-variables.c) | [Calculer un total](../fr/practice.md) · [Calculate a total](../en/practice.md) |
| 3 | [Conditions](lessons/03-if-else.c) | [Appliquer une remise](../fr/practice.md#3-appliquer-un-tarif) · [Apply a discount](../en/practice.md#3-apply-a-discount) |
| 4 | [Boucles · Loops](lessons/04-loops.c) | [Numéroter les tickets](../fr/practice.md#4-numéroter-les-tickets) · [Number the tickets](../en/practice.md#4-number-the-tickets) |
| 5 | [Fonctions · Functions](lessons/05-functions.c) | [Isoler le calcul](../fr/practice.md#5-isoler-le-calcul-du-prix) · [Extract the calculation](../en/practice.md#5-give-the-price-calculation-its-own-function) |
| 6 | [Tableaux et chaînes · Arrays and strings](lessons/06-strings.c) | [Parcourir un mot](../fr/exercises.md#3-lire-puis-inverser-un-mot) · [Walk through a word](../en/exercises.md#3-read-and-reverse-a-word) |

Après l’étape 5, faites les deux premiers exercices. La leçon 6 prépare le troisième. Les guides contiennent les consignes, des indices et les commandes de comparaison.

After step 5, do the first two exercises. Lesson 6 prepares you for the third one. The guides include instructions, hints and comparison commands.

**[Exercices guidés](../fr/exercises.md)** · **[Guided exercises](../en/exercises.md)**

| Fichier à compléter / Starter | Résultat attendu / Expected output |
|---|---|
| [Calculatrice · Calculator](exercises/ex01-calculator.c) | [6 calculs / calculations](expected/ex01-calculator.txt) |
| [FizzBuzz](exercises/ex02-fizzbuzz.c) | [20 lignes / lines](expected/ex02-fizzbuzz.txt) |
| [Inversion · Reversal](exercises/ex03-string-reverse.c) | [4 chaînes / strings](expected/ex03-string-reverse.txt) |

## Compilation rapide

Depuis `01-c-fundamentals`, choisissez une commande. Remplacez le chemin du fichier source pour lancer un autre exemple. Chaque fichier contient son propre `main` et se compile séparément.

From `01-c-fundamentals`, pick one command. Change the source path to run another example. Each file has its own `main` and builds separately.

**Windows · Developer Command Prompt**

```batch
cl /nologo /std:c11 /W4 lessons\01-hello-world.c /Fe:program.exe && program.exe
```

**Linux · GCC**

```bash
gcc -std=c11 -Wall -Wextra lessons/01-hello-world.c -o program && ./program
```

**Linux ou macOS · Clang**

```bash
clang -std=c11 -Wall -Wextra lessons/01-hello-world.c -o program && ./program
```

`Hello, World!` confirme que le compilateur et le terminal fonctionnent. Pour commencer à modifier le programme, revenez à [l’atelier](../fr/start-here.md#3-atelier).

`Hello, World!` confirms that your compiler and terminal work. Start editing in the [workshop](../en/start-here.md#3-workshop).

**[Auto-évaluation · Self-assessment](CHECKPOINT.md)**
