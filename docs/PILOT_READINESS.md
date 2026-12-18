# LegacyGuard — préparation au premier pilote payant

## Décision de produit (18 décembre 2026)

**Geler les ajouts fonctionnels** et tester le besoin commercial. LegacyGuard reste un **prototype strictement local** ; ce n'est pas un service SaaS, une attestation de conformité au Cyber Resilience Act (CRA), un pentest ou une certification de remédiation. Les données clients privées ne doivent pas être importées dans ce prototype sans validation des conditions de traitement et autorisation explicite.

### Quatre corrections prioritaires avant démonstration

1. **Plus de 60 fiches d'avis OSV.** Porter la limite technique à 400 **identifiants distincts** et utiliser quatre travailleurs réseau, avec une enveloppe maximale de 45 secondes. Une réponse manquante ou un plafond atteint laisse l'avis et marque le scan `PARTIAL` : jamais de faux `CHECKED`.
2. **Indicateurs visibles même en mode partiel.** Inclure les correspondances OSV effectivement trouvées pendant les scans `PARTIAL` dans le total historique, mais afficher séparément les nombres d'analyses complètes et partielles. Les scans `NOT_CHECKED` ne doivent pas gonfler les avis connus.
3. **Seuil documentaire commun de remédiation.** Pour une dépendance dont **tous** les avis non retirés sont enrichis avec des versions `fixed` numériques, calculer le plus petit seuil candidat couvrant les événements documentés. Cette borne n'est **pas** une preuve de correction de toutes les failles : les versions concernées peuvent appartenir à des branches différentes ou avoir des réintroductions. Exiger une vérification OSV de cette version, des dépendances Maven/BOM et des tests avant toute proposition finale. Si les données sont insuffisantes, afficher « non déterminable ».
4. **Lisibilité du rapport.** Afficher une synthèse de cinq décisions max avant les détails, retirer les numéros de versions des modules visibles, conserver la longue annexe technique en soutien plutôt que comme livrable principal.

## Offre à tester : diagnostic de dépendances Java

**Client visé :** petit éditeur de logiciels Java/Spring Boot disposant de 1 à 3 applications legacy et souhaitant prioriser les mises à jour de sécurité.

**Livrable pilote (hypothèse commerciale) :** audit autorisé d'un périmètre défini ; état des dépendances ; couverture OSV explicitée ; top 5 risques *à qualifier* ; versions candidates à tester ; recommandations et contraintes Maven/BOM ; compte rendu de restitution de 30 à 45 min. **Aucune modification de code incluse**. Ne pas promettre « conforme CRA », « sécurisé » ou « toutes les failles corrigées ».

**Prix d'expérimentation :** 400 à 900 € selon le périmètre et le temps confirmé (hypothèse non validée). Un pilote à 690 € pour 7 heures totales, par exemple, représente environ 98,6 €/h de chiffre d'affaires avant cotisations sociales, fiscalité, éventuelle TVA et frais. Prévoir le temps de prospection, de cadrage, de vérification manuelle et d'administration.

**Interactivité et discrétion :** messages ciblés privés, un entretien de qualification, restitution privée, support court. Pas de vidéo avec visage ni de présence publique nécessaire ; identité du prestataire et facturation conformes aux obligations légales.

### Test commercial sans nouvel investissement technique

- **Précondition :** vérifier par écrit l'autorisation de cumul d'activité, les clauses de confidentialité/non-concurrence et les éventuels droits sur le code et les outils. Ne jamais utiliser un client, un SBOM, des données ou un équipement appartenant à l'employeur sans autorisation.
- **48 heures :** produire un rapport exemple sur un projet open source, avec une synthèse lisible en une page et une annexe technique ; préparer la fiche d'offre au forfait.
- **14 jours :** contacter 20 à 30 éditeurs ciblés (sans spam), suivre réponses, problèmes évoqués, demandes de devis et objections. Budget additionnel **0 €** hors coûts déjà engagés ; ne pas acheter d'outil marketing.
- **Mesures :** taux de réponse, entretiens obtenus, devis demandés, pilotes **payés**, marge réelle et heures totales par mission.
- **Décision :** poursuivre si au moins cinq échanges qualifiés et un pilote payé ; sinon revoir segment et valeur de l'offre, pas coder une version de plus.

## Contexte réglementaire et concurrence

- Obligations de notification CRA applicables depuis le **11 septembre 2026** pour les fabricants concernés, notamment les vulnérabilités activement exploitées et incidents graves ; obligations principales à partir du **11 décembre 2027**. L'application du CRA dépend du type de produit et du rôle de l'entreprise. Un rapport SBOM n'est pas à lui seul une attestation de conformité.
- **OSV-Scanner V2** offre déjà une remédiation guidée sur Maven (stratégie `override`), en plus des scans. LegacyGuard ne doit donc pas vendre la commodité de l'API OSV comme une innovation unique ; sa valeur différenciante à tester est le **diagnostic humain priorisé**, la documentation des incertitudes et le plan de migration Java/Spring.

Sources officielles :
- Commission européenne : https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act
- CRA — obligations de notification : https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- OSV-Scanner Guided Remediation : https://google.github.io/osv-scanner/experimental/guided-remediation/

Ce plan est un **test de demande**, pas une prévision de revenu.
