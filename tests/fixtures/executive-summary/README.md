# Fixtures de la synthèse dirigeant (PR 1)

`petclinic-partial-simulated.json.gz` est une **démonstration simulée**. Elle n'est issue d'aucune analyse réelle.

- **Source** : `tests/fixtures/petclinic-28ea39c/scan.json.gz`, analyse réelle de PetClinic sur main `3a817cf`.
- **Simulation** : 25 des 86 entrées d'inventaire, régulièrement espacées (indices `i × 86 // 25`), sont marquées
  `OSV_REQUEST_FAILED`, et leurs avis sont retirés. Le scan passe en `PARTIAL`, 61/86 interrogés, avec l'avertissement OSV.
  L'identifiant devient `simulated-partial-petclinic-28ea39c` et le projet porte « (simulated partial) ».
  Le reste (KEV, EPSS, preuves Spring Boot et cibles) est inchangé.
- **Reproduction**, depuis la racine du dépôt, en bibliothèque standard seulement et sans réseau :
  `python3 tests/fixtures/executive-summary/make_fixtures.py`
- **Empreinte SHA-256** : `a854c837757970bef2c137c73f36e0140212619af2e50418ebcbbcf56c0f58a5`.
  `tests/test_executive_summary_fixtures.py` régénère le fichier dans un dossier temporaire et vérifie qu'il est identique
  octet pour octet.

Les autres cas limites (archive sans couverture, couverture incohérente, KEV ou EPSS indisponibles, gravité sur la cible,
doublons KEV, nouvel avis critique) sont construits en mémoire par `ExecutiveSummaryTests`, à partir des fixtures réelles.
