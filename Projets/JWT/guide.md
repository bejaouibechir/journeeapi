# 🚀 GUIDE DE DÉMARRAGE RAPIDE

## Installation et Lancement en 3 étapes

### Étape 1: Installer les dépendances
```bash
pip install -r requirements.txt
```

### Étape 2: Vérifier MySQL
Assurez-vous que votre container MySQL tourne sur le port 3307 :
```bash
docker ps
```
Vous devriez voir `hydra_mysql_test` sur le port `0.0.0.0:3307->3306/tcp`

### Étape 3: Lancer l'API
```bash
python app.py
```
Ou utilisez le script de démarrage :
```bash
./start.sh
```

L'API démarre sur **http://localhost:5000** 🎉

---

## 🧪 Tester en 30 secondes

### Option A: Script automatique
```bash
python demo_test.py
```

### Option B: Test manuel rapide

**1. Se connecter en tant qu'admin:**
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}'
```

**2. Copier le token de la réponse**

**3. Tester un endpoint:**
```bash
curl -X GET http://localhost:5000/api/resources/admin \
  -H "Authorization: Bearer VOTRE_TOKEN_ICI"
```

### Option C: Postman
1. Importer `API_JWT_Demo.postman_collection.json`
2. Exécuter "Login as Admin"
3. Le token est automatiquement sauvegardé
4. Tester les autres endpoints

---

## 📊 Scénarios de Démonstration

### ✅ Ce qui fonctionne

**Admin peut tout faire:**
- ✓ Ressources publiques
- ✓ Ressources modération
- ✓ Ressources admin
- ✓ Créer/supprimer

**Moderator peut modérer:**
- ✓ Ressources publiques
- ✓ Ressources modération
- ✗ Ressources admin
- ✗ Créer/supprimer

**User est limité:**
- ✓ Ressources publiques
- ✗ Tout le reste

### ❌ Ce qui échoue (et c'est normal!)

- Sans token → **401 Unauthorized**
- Token invalide → **401 Invalid Token**
- Rôle insuffisant → **403 Forbidden**

---

## 🎯 Points Clés à Montrer

1. **Le token JWT contient les claims:**
   - user_id, username, role, email
   - Ces claims sont vérifiés à chaque requête
   - Pas besoin de requête BDD pour vérifier les permissions

2. **L'autorisation est basée sur les rôles:**
   - Les décorateurs `@role_required` vérifient le rôle
   - Différents endpoints pour différents niveaux d'accès
   - Hiérarchie claire: User < Moderator < Admin

3. **Sécurité multicouche:**
   - Mots de passe hashés (bcrypt)
   - Tokens signés (JWT)
   - Vérification à chaque endpoint
   - Expiration automatique (24h)

---

## 🔑 Comptes de Test

| Username | Password | Rôle | Accès |
|----------|----------|------|-------|
| admin | admin123 | admin | 🟢🟢🟢 Complet |
| moderator | mod123 | moderator | 🟢🟢🔴 Modéré |
| user | user123 | user | 🟢🔴🔴 Limité |

---

## 📝 Endpoints Principaux

```
POST   /api/auth/login          → Obtenir un token
GET    /api/auth/verify         → Vérifier un token

GET    /api/resources/public    → Tous (authentifiés)
GET    /api/resources/moderate  → Moderator + Admin
GET    /api/resources/admin     → Admin seulement

GET    /api/users               → Moderator + Admin
POST   /api/resources           → Admin seulement
DELETE /api/users/:id           → Admin seulement
```

---

## 🐛 Problèmes Fréquents

**"Erreur de connexion MySQL"**
→ Vérifiez que le container MySQL tourne sur le port 3307

**"Module not found: flask"**
→ Installez les dépendances: `pip install -r requirements.txt`

**"401 Unauthorized"**
→ Vérifiez que le header Authorization est bien envoyé

**"403 Forbidden"**
→ Normal! L'utilisateur n'a pas les permissions nécessaires

---

## 📚 Documentation Complète

Consultez `README.md` pour:
- Architecture détaillée
- Structure de la base de données
- Exemples curl complets
- Configuration avancée
- Déploiement en production

---

Bon apprentissage! 🎓