# Lot 1C-2, PR A — préférences d'affichage et `?lang` sur les lectures JSON (serveur)

Base : main `1bf3e76`. Cette PR ne contient que le serveur. L'interface (catalogue français, puis anglais et boîte Paramètres) viendra avec les PR B et C, chacune après la fusion vérifiée de la précédente. Elle ne change ni le moteur, ni les exports, ni le thème.

## Fichier `preferences.json`

- **Emplacement :** dans le dossier qui contient le dossier des rapports (`~/.legacyguard/preferences.json` pour le JAR livré). `PreferencesStore` reçoit ce dossier de `ApiServer` et ne lit jamais l'environnement.
- **Format strict :** `{"schema":1,"interfaceLanguage":"fr"|"en","reportLanguage":"fr"|"en"}`, en UTF-8 sans BOM, 1 Kio au plus, sans autre clé. Le nombre `schema` ne s'écrit qu'avec les chiffres ASCII 0-9, sans zéro en tête. Sont aussi refusés les clés en double, les séquences d'échappement et tout contenu après l'objet.
- **Fichier absent :** français / français (`DEFAULT_MISSING`), et rien n'est écrit.
- **Fichier invalide :** français / français (`DEFAULT_INVALID`). Le fichier n'est ni réécrit, ni migré, ni supprimé, et un avertissement sans contenu s'affiche une fois.
- **Écriture :** fichier temporaire dans le même dossier (droits 600 quand le système le permet), vidé sur disque, puis remplacé par un déplacement atomique (`ATOMIC_MOVE`). Si le système ne sait pas faire ce remplacement atomiquement, l'écriture est refusée et l'ancien fichier reste intact. Il n'y a jamais de repli non atomique.
- **Lien symbolique ou dossier à la place du fichier :** refusé, la cible n'est pas touchée.
- **Jamais stocké :** code d'accès, session, jeton CSRF, rôle, identité, identifiant d'analyse, chemin.

## Routes

| Appel | Contrat |
|---|---|
| `GET /api/v1/preferences/display` (public) | `{"interfaceLanguage":"fr"\|"en"}` et rien d'autre ; `fr` si le fichier est invalide ; aucune session lue ni créée, aucun cookie ; autres méthodes : 405 |
| `GET /api/v1/preferences` (session) | `{"schema":1,"interfaceLanguage":…,"reportLanguage":…,"source":"FILE"\|"DEFAULT_MISSING"\|"DEFAULT_INVALID"}`, jamais de chemin |
| `PUT /api/v1/preferences` | Contrôles dans cet ordre : session (401) ; opération `PREFERENCES_WRITE` (403, `UNAVAILABLE` si la capacité manque) ; même origine et `X-CSRF-Token` (403) ; un seul en-tête `Content-Type` égal à `application/json`, avec au plus le paramètre `charset=utf-8` (nu ou entre guillemets ; casse ASCII libre ; espaces ou tabulations seulement autour de `;`), sinon 415 ; 1 Kio au plus (413) ; corps exact avec les deux clés (400). Tous ces refus ont lieu avant toute écriture. En cas d'échec d'écriture : 500, réglages précédents conservés. En cas de succès : 200 avec la valeur relue |

L'opération `PREFERENCES_WRITE` est ouverte au rôle Lecteur, donc à tous les rôles connectés (décision D3). Elle utilise la capacité `PREFERENCES` du module core, présente dans les trois distributions et dans toutes les missions. Les 16 opérations existantes gardent toutes leurs décisions (`tests/fixtures/preferences-1c2/operations-1bf3e76.txt`, contrôlé par `CapabilitiesTests` C2-1).

## `?lang` sur trois lectures JSON

`GET /api/v1/scans/{id}`, `/remediations` et `/dependencies` acceptent le même `?lang` strict que les exports : un `?lang` vide, sans valeur, en majuscules, inconnu ou répété donne 400. Le serveur ne fait qu'appeler les producteurs existants sous `ReportLanguage.render`, sans traduction après coup. Seuls 26 chemins changent avec la langue (liste figée dans `tests/preferences_1c2.py`). Sans `?lang`, la réponse reste celle de main, et les préférences ne changent jamais une réponse de l'API ni un export.

## Isolation des tests

Avec `LEGACYGUARD_TEST_ISOLATION=1`, le serveur refuse de démarrer si le dossier des préférences est sous le dossier de l'utilisateur. Ce dossier est comparé par chemin réel et vaut pour le `user.home` de la JVM comme pour `HOME` et `USERPROFILE`. `test.sh` relève l'état du vrai `~/.legacyguard/preferences.json` au début de la suite et vérifie qu'il est identique à la fin.

## Ordre des clés : constat sur main

Main `1bf3e76` ne produit pas les mêmes octets d'un lancement à l'autre pour certaines réponses : les objets construits avec `Map.of` changent d'ordre à chaque démarrage de la JVM. Les valeurs, elles, ne changent pas. La référence (`tests/fixtures/preferences-1c2/reference-1bf3e76.json.gz`, SHA-256 inscrit dans le script) relève l'ordre des clés de chaque objet, par chemin, sur 6 lancements de main × 12 rapports. Le contrôle J2 exige :
- les mêmes valeurs que main ;
- le même ordre des clés partout où main le garde stable.

Seuls les chemins dont l'ordre varie déjà sur main sont comparés en JSON canonique. Le moteur n'est pas modifié pour cela.

## Tests

- `PreferencesStoreTests` : absent, invalide (25 variantes), lien symbolique, dossier, échecs d'écriture injectés, déplacement atomique indisponible, dossier en lecture seule, corps strict, 20 écritures et 4 lecteurs simultanés, fichier temporaire orphelin, garde d'isolation.
- `PreferencesApiTests` (HTTP) : lecture publique, refus N1 à N7 avec le dossier inchangé après chacun, écriture par les 3 rôles, fichier invalide, échec d'écriture, capacité absente, `?lang` (J2, J3), préférences sans effet sur les réponses.
- `tests/preferences_1c2.py`, sur les trois JAR :
  - J1 : différence FR/EN limitée aux 26 chemins, tous observés ; valeurs anglaises identiques à celles des producteurs de main ; mutations détectées ;
  - J2 à J5 : sans `?lang`, mêmes réponses que main (valeurs et ordre stable des clés) ; 400 sur un `?lang` invalide ; `/session` et `/capabilities` identiques hors ajouts explicites ; liste, comparaison et preuves inchangées ;
  - S : sécurité dans les trois distributions ;
  - P1 : garde d'isolation et vrais réglages inchangés ; P2 : deux processus, 20 écritures ; T4 : redémarrage sur un autre port.
