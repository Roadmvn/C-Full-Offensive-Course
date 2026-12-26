**Français** · [English](../en/start-here.md)

# Écrire votre premier programme en C

Votre premier objectif est d’afficher deux lignes de votre choix. Vous pouvez commencer sans connaître le binaire ni le fonctionnement du processeur. Un éditeur de texte et un compilateur suffisent pour ces exercices locaux.

## 1. Préparer le poste

L’**éditeur** sert à écrire du texte. Le **terminal** est la fenêtre où vous tapez une commande puis appuyez sur Entrée. Le **compilateur** transforme le fichier texte en programme exécutable.

Choisissez **une** ligne du tableau pour tout le parcours. Si le compilateur manque, faites les étapes 1 et 2 du guide correspondant, puis revenez ici.

| Système | Terminal | Vérification |
|---|---|---|
| [Windows](setup/windows.md) | Developer Command Prompt for Visual Studio | `cl` |
| [Linux](setup/linux.md) | Terminal | `gcc --version` ou `clang --version` |
| [macOS](setup/macos.md) | Terminal | `clang --version` |

**Windows avec Ubuntu sous WSL** — si vous disposez déjà de cet environnement, ouvrez Ubuntu et suivez la ligne Linux. Vous pouvez aussi taper `wsl` depuis un terminal Windows ouvert dans le dossier du cours, puis vérifier `gcc --version`. Gardez ensuite le même terminal Linux.

Si le terminal affiche le nom et la version du compilateur, continuez. Si le guide d’installation vous a déjà fait afficher `Hello, World!`, restez dans `01-c-fundamentals` et [passez à l’écriture](#3-atelier).

## 2. Ouvrir le dossier du cours

**Le cours est déjà sur votre disque ?** Ouvrez le terminal dans le dossier qui contient `README.md` et `01-c-fundamentals`. Pour changer de dossier, tapez `cd` suivi d’une espace et du chemin entre guillemets. Sous Windows, utilisez `cd /d` pour changer aussi de lecteur.

**Vous partez de GitHub ?** À la racine du dépôt, choisissez **Code → Download ZIP**, extrayez l’archive et ouvrez le dossier extrait. Si vous avez déjà les fichiers, passez directement à la commande qui suit l’encadré.

<details>
<summary>Autre possibilité pour télécharger le cours avec Git</summary>

Vérifiez d’abord que Git est disponible.

```bash
git --version
```

Si nécessaire, [installez Git](https://git-scm.com/downloads/) et rouvrez le terminal. Depuis un dossier où vous pouvez écrire, exécutez une seule fois les deux commandes suivantes.

```bash
git clone https://github.com/Roadmvn/C-Full-Offensive-Course.git
cd C-Full-Offensive-Course
```

</details>

Depuis la racine du cours, entrez dans le module. Si vous y êtes déjà, ignorez cette commande.

```bash
cd 01-c-fundamentals
```

Tapez `dir` sous Windows ou `ls` sous Linux et macOS. Vous devez voir `lessons`, `exercises` et `solutions`. Gardez ce terminal ouvert.

## 3. Atelier

1. Dans votre éditeur, ouvrez le dossier `01-c-fundamentals`. Créez un fichier texte nommé `atelier.c` juste à côté du dossier `lessons`. Vérifiez que le nom ne finit pas par `.txt`.
2. Ouvrez le [modèle de départ](../01-c-fundamentals/lessons/01-hello-world.c) dans un autre onglet. Tapez dans votre fichier les lignes de `#include` jusqu’à l’accolade fermante `}`. Le commentaire en bas est facultatif.
3. Enregistrez. Dans le terminal, lancez **une seule** des commandes ci-dessous. La partie après `&&` démarre le programme uniquement si la compilation a réussi.

**Windows · MSVC**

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

La dernière ligne doit être celle-ci.

```text
Hello, World!
```

## 4. Lire et modifier le programme

| Dans le fichier | Rôle |
|---|---|
| `#include <stdio.h>` | Rend disponible la déclaration de `printf` pour le compilateur. |
| `int main(void)` | Le programme commence dans cette fonction. Elle ne reçoit aucun argument et renvoie un entier. |
| `{` et `}` | Délimitent le bloc d’instructions à exécuter. |
| `printf("Hello, World!\n");` | Affiche le texte entre guillemets. `\n` passe à la ligne et `;` termine cette instruction. |
| `return 0;` | Termine la fonction et signale le succès au système. Le zéro ne s’affiche pas. |

**À vous.** Remplacez le message par `Cinema` en gardant le retour à la ligne. Avant `return 0;`, ajoutez un second appel à `printf` pour afficher `Ticket 1`. Enregistrez, rappelez la commande précédente avec la flèche ↑ et appuyez sur Entrée.

```text
Cinema
Ticket 1
```

Retirez le premier `\n`. Prévoyez le résultat puis recompilez. Si vous obtenez `CinemaTicket 1`, vous avez trouvé ce qui sépare les lignes. Remettez le retour à la ligne.

## 5. Réparer une erreur

Retirez volontairement le `;` du premier appel, enregistrez et recompilez. Le compilateur peut signaler l’erreur **à la ligne suivante**, là où la suite ne lui paraît plus valide. Lisez le premier diagnostic, vérifiez aussi la ligne précédente, rétablissez le caractère et recompilez.

- **Fichier introuvable** — vérifiez le dossier et le nom exact de `atelier.c`.
- **Ancien message** — enregistrez le bon fichier, puis relancez la commande complète. L’exécutable seul conserve la version précédente.
- **Commande inconnue** — revenez au guide de votre système. Sous Windows, rouvrez le terminal de développement.

**Vous savez faire apparaître les deux lignes et réparer l’erreur ?** Gardez votre fichier et [construisez la billetterie](practice.md).

Pour comprendre ce que le compilateur produit, consultez [Du code source à l’exécution](../00-prerequisites/lessons/05-code-a-execution.md). Les [règles du laboratoire](safety/lab-safety.md) s’appliquent avant tout travail pratique de sécurité.
