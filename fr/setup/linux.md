**Français** · [English](../../en/setup/linux.md)

# Installation Linux : GCC ou Clang

Si `gcc --version` ou `clang --version` fonctionne déjà, passez à la compilation. Les commandes ci-dessous installent GCC et les outils de base. Utilisez uniquement le bloc de votre distribution.

Git est requis pour cloner le dépôt du cours. Si vous utilisez Git, vérifiez `git --version` et consultez les [téléchargements Git](https://git-scm.com/downloads/) si nécessaire. L’archive ZIP fonctionne sans Git.

## 1. Installer les outils

**Ubuntu ou Debian :**

```bash
sudo apt update
sudo apt install build-essential
```

**Fedora :**

```bash
sudo dnf install gcc glibc-devel
```

**Arch Linux :**

```bash
sudo pacman -Syu --needed base-devel
```

Ces commandes modifient les paquets système et peuvent demander votre mot de passe administrateur. Ne combinez pas les commandes de distributions différentes.

## 2. Vérifier le compilateur

```bash
gcc --version
```

Vous devez voir la version de GCC. Si vous utilisez déjà Clang, vérifiez plutôt `clang --version`. Un seul compilateur suffit.

## 3. Vérifier la première compilation

Depuis la racine du dépôt, compilez avec GCC :

```bash
cd 01-c-fundamentals
gcc -std=c11 -Wall -Wextra lessons/01-hello-world.c -o hello-world && ./hello-world
```

ou avec Clang :

```bash
cd 01-c-fundamentals
clang -std=c11 -Wall -Wextra lessons/01-hello-world.c -o hello-world && ./hello-world
```

La sortie attendue du programme est `Hello, World!`. Revenez au [premier programme](../start-here.md#3-atelier) à l’étape 3. Restez dans `01-c-fundamentals`, vous y êtes déjà.

## Nettoyage ou désinstallation

Supprimez le programme généré dans `01-c-fundamentals` :

```bash
rm hello-world
```

Si vous désinstallez ensuite des paquets, utilisez le même gestionnaire de paquets et ne retirez que ceux installés exclusivement pour ce cours. Des groupes de développement comme `build-essential` ou `base-devel` peuvent être partagés par d'autres projets ; consultez donc l'historique et les dépendances du gestionnaire avant de les retirer.

[Accueil du cours](../README.md) · [Sécurité du labo](../safety/lab-safety.md)
