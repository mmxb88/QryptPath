# Résultats observés — Banc synthétique PRODUCT-QUALITY-02

Les valeurs de latence, CPU et RSS sont médiane / p95 nearest-rank sur 12 essais par charge. Le p95 est ici le maximum. La taille est logique, non la quantité d'E/S physiques. Voir les 36 échantillons et les hypothèses dans `benchmark.json` et `README.md`.

| Entrées | Registres indépendants | Latence (s) | CPU (s) | RSS pic (Mio) | CBOM logique (Mio) |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 1 | 0.090 / 0.129 | 0.087 / 0.126 | 31.445 / 31.449 | 1.704 |
| 10,000 | 1 | 1.159 / 1.331 | 1.147 / 1.315 | 146.486 / 146.516 | 17.034 |
| 100,000 | 10 | 13.230 / 13.810 | 13.109 / 13.691 | 196.047 / 196.168 | 170.338 |

- **Fidélité :** aucune empreinte fictive manquante ou supplémentaire, et toutes les références de signatures ont été résolues dans les 36 essais (un ou plusieurs fichiers suivant la taille); la qualité native des découvertes ne découle pas de ce test.
- **Limite :** une 10 001e observation dans un registre de 10 000 est refusée ; l'empreinte du registre sérialisé reste identique. 100 000 entrées passent en dix registres séparés, pas en un seul. La qualification de volumétrie ne prouve aucune capacité à corréler des preuves entre morceaux.
- **Stabilité courte :** 45.413 s, 409 tours complets en un processus à 1 000 entrées; 409,000 entrées vérifiées. Pics RSS cumulés premier/dernier tours : 31.527 / 33.664 Mio. Ne prouve ni endurance prolongée ni absence de fuite.
- **Interopérabilité :** un export séparé à 1 000 certificats (1 001 composants) satisfait la validation de schéma CycloneDX 1.6 (zéro erreur) sans accès réseau. Aucun import réel dans CBOMkit testé.
- **Implication produit :** mesurer la part du coût due à sérialisation et aux duplications avant d'augmenter les plafonds; privilégier un export/agrégateur borné qui conserve la provenance. Puis mesurer véritable parcours de l'analyste, diversité de sources, format concurrents et stabilité de 24 h, séparément de ces essais synthétiques.


Source de référence / baseline: `1598d14138f9c3605d9252a030304736f8ab0dc3`, avant le correctif de certificats historiques. Reproduction depuis un checkout : `PYTHONPATH=. python tests/benchmark_product_quality02.py --samples 12 --soak-seconds 45 --temp-root /tmp`. Les fixtures sont synthétiques, sans données client.
