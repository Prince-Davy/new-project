# Modules et distributions (3.0, lot 1B)

Chaque fichier `ID.txt` liste les sources d'un module (une par ligne, relatives à `src/main/java/com/legacyguard/`)
et, sur la ligne `requires:`, les modules dont il a besoin pour compiler. `package.sh` compile chaque module seul,
dans cet ordre, avec pour seul chemin de classes la sortie des modules requis : une dépendance non déclarée est une
erreur de compilation, pas un oubli silencieux.

| Distribution | Modules |
|---|---|
| standard | core, pom-model, java-analysis, java-patch, java-build, connector-github |
| java-patch | core, pom-model, java-analysis, java-patch, java-build |
| consultation | core |

Toute source de `src/main/java` appartient à exactement un module ; une source non affectée, affectée deux fois ou
listée sans exister (pour un module de la distribution construite) arrête la construction. Les sources d'un module
exclu peuvent être absentes : c'est ainsi que la distribution `consultation` se construit depuis une copie qui ne
contient que le cœur (voir `tests/isolation_1b.py`, P1).
