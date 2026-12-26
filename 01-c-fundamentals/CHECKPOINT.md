# Auto-évaluation · Self-assessment

## Français

### 1. Vérifier les programmes

Utilisez les [commandes de comparaison](../fr/exercises.md). Chaque case correspond à un résultat que vous pouvez observer.

- [ ] Après avoir changé le texte et recompilé [mon premier programme](../fr/start-here.md), je vois mon nouveau message.
- [ ] Ma [billetterie](../fr/practice.md) produit un ticket par place. Pour 0, 2, 3 et 4 places, les totaux sont 0, 16, 18 et 24.
- [ ] Les [six calculs](expected/ex01-calculator.txt) concordent. Je peux expliquer pourquoi la division par zéro est écartée avant le calcul.
- [ ] Les [vingt lignes de FizzBuzz](expected/ex02-fizzbuzz.txt) concordent. La ligne 15 contient uniquement `FizzBuzz`.
- [ ] Les [quatre inversions](expected/ex03-string-reverse.txt) concordent. Le mot vide reste vide et la marque `'\0'` reste à sa place.

### 2. Changer une règle sans corrigé

Dans `atelier.c`, modifiez uniquement la fonction de prix. Le plein tarif reste à 8 €. **À partir de quatre places, chaque place coûte 5 €.** Prévoyez le montant avant chaque essai. Comptez aussi les tickets imprimés.

| Places | 0 | 1 | 3 | 4 | 5 |
|---|---:|---:|---:|---:|---:|
| Total en euros | 0 | 8 | 24 | 20 | 25 |

Si trois places coûtent 15 €, vérifiez le seuil. Si quatre places coûtent 32 €, vérifiez si l’égalité est incluse. Si le total est juste mais qu’un ticket manque, vérifiez la condition de la boucle. Expliquez pourquoi vous avez pu changer le prix sans modifier la boucle.

Quand ces essais réussissent, revenez aux [notions sur la mémoire](../00-prerequisites/lessons/03-memoire.md) ou choisissez [la suite du parcours](../fr/paths.md).

## English

### 1. Check your programs

Use the [comparison commands](../en/exercises.md). Each item has an observable result.

- [ ] After editing and rebuilding [my first program](../en/start-here.md), I see my new message.
- [ ] My [ticket office](../en/practice.md) prints one ticket per seat. For 0, 2, 3 and 4 seats the totals are 0, 16, 18 and 24.
- [ ] All [six calculations](expected/ex01-calculator.txt) match. I can explain why the program rules out division by zero before calculating.
- [ ] All [twenty FizzBuzz lines](expected/ex02-fizzbuzz.txt) match. Line 15 contains only `FizzBuzz`.
- [ ] All [four reversals](expected/ex03-string-reverse.txt) match. The empty word stays empty and the `'\0'` marker stays in place.

### 2. Change a rule without a solution

In `atelier.c`, change only the price function. Keep the regular price at €8. **When buying four or more tickets, each ticket costs €5.** Predict each total before running the program. Count the printed tickets too.

| Tickets | 0 | 1 | 3 | 4 | 5 |
|---|---:|---:|---:|---:|---:|
| Total in euros | 0 | 8 | 24 | 20 | 25 |

If three tickets cost €15, check the threshold. If four cost €32, check whether your condition includes equality. If the total is right but a ticket is missing, check the loop condition. Explain why you could change the price without changing the loop.

When these checks pass, review [memory basics in French](../00-prerequisites/lessons/03-memoire.md) or [choose your next path](../en/paths.md).
