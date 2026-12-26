# Comprendre la machine

Pour écrire votre premier programme, commencez par [l’atelier C](../fr/start-here.md) · [First C program](../en/start-here.md).

Ces cinq lectures et leurs exercices écrits peuvent se faire en parallèle. Si vous venez de compiler votre premier fichier, [Du code source à l’exécution](lessons/05-code-a-execution.md) explique ce qu’il est devenu.

## Objectifs d'apprentissage

A la fin de cette phase, vous serez capable de :

- [ ] Convertir entre binaire, decimal et hexadecimal
- [ ] Expliquer comment un processeur execute des instructions
- [ ] Decrire l'organisation de la memoire (stack, heap, etc.)
- [ ] Comprendre le role du systeme d'exploitation
- [ ] Lire et interpreter des dumps memoire en hexadecimal

## Contenu du Module

### Cours Theoriques

| # | Cours | Duree | Description |
|---|-------|-------|-------------|
| 01 | [Systemes de Numeration](lessons/01-systemes-numeration.md) | 45 min | Binaire, decimal, hexadecimal |
| 02 | [Le Processeur (CPU)](lessons/02-processeur.md) | 60 min | Architecture, registres, cycle d'execution |
| 03 | [La Memoire](lessons/03-memoire.md) | 60 min | RAM, stack, heap, segments |
| 04 | [Le Systeme d'Exploitation](lessons/04-systeme-exploitation.md) | 45 min | Role, processus, appels systeme |
| 05 | [Du Code Source a l'Execution](lessons/05-code-a-execution.md) | 30 min | Compilation, chargement, execution |

### Exercices Pratiques

| # | Exercice | Difficulte | Concepts |
|---|----------|------------|----------|
| 01 | [Conversions Numeriques](exercises/exercice-01.md) | * | Binaire, hexa, decimal |
| 02 | [Lecture Hexadecimale](exercises/exercice-02.md) | ** | Interpretation de dumps |
| 03 | [Analyse de Stack](exercises/exercice-03.md) | ** | Comprendre la pile |
| 04 | [Quiz Complet](exercises/exercice-04.md) | *** | Tous les concepts |

## Prerequis

**Aucun.** Vous pouvez lire ces chapitres sans compilateur.

## Temps Estime

- Cours : ~4 heures
- Exercices : ~2 heures
- **Total : ~6 heures**

## Schema Conceptuel

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           ARCHITECTURE SIMPLIFIEE                           │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │                              CPU                                     │   │
│   │   ┌─────────────────────────────────────────────────────────────┐   │   │
│   │   │  Registres: EAX, EBX, ECX, EDX, ESI, EDI, EBP, ESP, EIP    │   │   │
│   │   └─────────────────────────────────────────────────────────────┘   │   │
│   │                              │                                       │   │
│   │                     Execute les instructions                        │   │
│   └──────────────────────────────┼──────────────────────────────────────┘   │
│                                  │                                          │
│                            ┌─────┴─────┐                                    │
│                            │    BUS    │                                    │
│                            └─────┬─────┘                                    │
│                                  │                                          │
│   ┌──────────────────────────────┼──────────────────────────────────────┐   │
│   │                           MEMOIRE                                    │   │
│   │   ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌──────────┐   │   │
│   │   │    STACK    │  │    HEAP     │  │    DATA     │  │   TEXT   │   │   │
│   │   │  Variables  │  │  Allocation │  │  Variables  │  │   Code   │   │   │
│   │   │   locales   │  │  dynamique  │  │  globales   │  │ compile  │   │   │
│   │   └─────────────┘  └─────────────┘  └─────────────┘  └──────────┘   │   │
│   └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Conseils

1. **Prenez des notes manuscrites** - Ecrire aide a memoriser
2. **Faites les conversions a la main** - Pas de calculatrice au debut
3. **Dessinez les schemas vous-meme** - La visualisation est cle
4. **Relisez si necessaire** - Ces concepts sont fondamentaux

## Navigation

| Precedent | Suivant |
|-----------|---------|
| - | [Phase 1 : Foundations](../01-c-fundamentals/) |

---

```
   ┌────────────────────────────────────────────┐
   │  Pret ? Commencez par les nombres...       │
   │  → lessons/01-systemes-numeration.md        │
   └────────────────────────────────────────────┘
```
