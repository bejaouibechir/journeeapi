#!/usr/bin/env python3
"""
Script de démonstration pour tester l'API JWT
Montre comment les claims JWT permettent l'authentification et l'autorisation
"""

import requests
import json
import time

# Configuration
BASE_URL = "http://localhost:5000"

def print_section(title):
    """Affiche un titre de section formaté"""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def print_response(response, show_token=False):
    """Affiche une réponse HTTP formatée"""
    print(f"\nStatut: {response.status_code}")
    try:
        data = response.json()
        if not show_token and 'token' in data:
            # Masquer une partie du token pour la lisibilité
            token = data['token']
            data['token'] = f"{token[:20]}...{token[-20:]}"
        print(json.dumps(data, indent=2, ensure_ascii=False))
    except:
        print(response.text)

def test_login(username, password):
    """Teste la connexion et retourne le token"""
    print(f"\n🔐 Connexion avec: {username} / {password}")
    response = requests.post(
        f"{BASE_URL}/api/auth/login",
        json={"username": username, "password": password}
    )
    print_response(response)
    
    if response.status_code == 200:
        return response.json()['token']
    return None

def test_endpoint(token, method, endpoint, description, data=None):
    """Teste un endpoint de l'API"""
    print(f"\n📡 {description}")
    print(f"   Endpoint: {method} {endpoint}")
    
    headers = {"Authorization": f"Bearer {token}"}
    
    if method == "GET":
        response = requests.get(f"{BASE_URL}{endpoint}", headers=headers)
    elif method == "POST":
        response = requests.post(f"{BASE_URL}{endpoint}", headers=headers, json=data)
    elif method == "DELETE":
        response = requests.delete(f"{BASE_URL}{endpoint}", headers=headers)
    
    print_response(response)
    return response

def main():
    """Fonction principale de démonstration"""
    
    print_section("DÉMONSTRATION API JWT - AUTHENTIFICATION ET AUTORISATION")
    print("\nCette démo montre comment les claims JWT permettent de:")
    print("  1. Authentifier les utilisateurs")
    print("  2. Autoriser l'accès aux ressources selon le rôle")
    print("\nRôles disponibles:")
    print("  • ADMIN      → Accès complet à toutes les ressources")
    print("  • MODERATOR  → Accès aux ressources publiques et de modération")
    print("  • USER       → Accès uniquement aux ressources publiques")
    
    # ========================================================================
    # TEST 1: UTILISATEUR ADMIN
    # ========================================================================
    print_section("TEST 1: UTILISATEUR AVEC RÔLE 'ADMIN'")
    
    admin_token = test_login("admin", "admin123")
    if not admin_token:
        print("❌ Échec de connexion admin")
        return
    
    print("\n✅ Token obtenu! Les claims contiennent:")
    print("   - user_id, username, role='admin', email")
    print("   - Expiration dans 24 heures")
    
    # Tester les différents endpoints avec le rôle admin
    test_endpoint(admin_token, "GET", "/api/resources/public", 
                  "Accès ressource publique (autorisé)")
    
    test_endpoint(admin_token, "GET", "/api/resources/moderate", 
                  "Accès ressource modération (autorisé)")
    
    test_endpoint(admin_token, "GET", "/api/resources/admin", 
                  "Accès ressource admin (autorisé)")
    
    test_endpoint(admin_token, "GET", "/api/users", 
                  "Liste des utilisateurs (autorisé)")
    
    test_endpoint(admin_token, "POST", "/api/resources", 
                  "Création d'une ressource (autorisé)",
                  {"name": "Nouvelle ressource", "description": "Créée par admin"})
    
    # ========================================================================
    # TEST 2: UTILISATEUR MODERATOR
    # ========================================================================
    print_section("TEST 2: UTILISATEUR AVEC RÔLE 'MODERATOR'")
    
    mod_token = test_login("moderator", "mod123")
    if not mod_token:
        print("❌ Échec de connexion moderator")
        return
    
    print("\n✅ Token obtenu! Les claims contiennent:")
    print("   - role='moderator'")
    
    # Tester les endpoints avec le rôle moderator
    test_endpoint(mod_token, "GET", "/api/resources/public", 
                  "Accès ressource publique (autorisé)")
    
    test_endpoint(mod_token, "GET", "/api/resources/moderate", 
                  "Accès ressource modération (autorisé)")
    
    test_endpoint(mod_token, "GET", "/api/users", 
                  "Liste des utilisateurs (autorisé)")
    
    print("\n⚠️  Tests d'accès REFUSÉS pour moderator:")
    
    test_endpoint(mod_token, "GET", "/api/resources/admin", 
                  "Accès ressource admin (REFUSÉ - 403 attendu)")
    
    test_endpoint(mod_token, "POST", "/api/resources", 
                  "Création d'une ressource (REFUSÉ - 403 attendu)",
                  {"name": "Tentative", "description": "Ne devrait pas fonctionner"})
    
    # ========================================================================
    # TEST 3: UTILISATEUR USER
    # ========================================================================
    print_section("TEST 3: UTILISATEUR AVEC RÔLE 'USER'")
    
    user_token = test_login("user", "user123")
    if not user_token:
        print("❌ Échec de connexion user")
        return
    
    print("\n✅ Token obtenu! Les claims contiennent:")
    print("   - role='user'")
    
    # Tester les endpoints avec le rôle user
    test_endpoint(user_token, "GET", "/api/resources/public", 
                  "Accès ressource publique (autorisé)")
    
    print("\n⚠️  Tests d'accès REFUSÉS pour user:")
    
    test_endpoint(user_token, "GET", "/api/resources/moderate", 
                  "Accès ressource modération (REFUSÉ - 403 attendu)")
    
    test_endpoint(user_token, "GET", "/api/resources/admin", 
                  "Accès ressource admin (REFUSÉ - 403 attendu)")
    
    test_endpoint(user_token, "GET", "/api/users", 
                  "Liste des utilisateurs (REFUSÉ - 403 attendu)")
    
    # ========================================================================
    # TEST 4: SANS TOKEN
    # ========================================================================
    print_section("TEST 4: ACCÈS SANS TOKEN (NON AUTHENTIFIÉ)")
    
    print("\n📡 Tentative d'accès sans token")
    response = requests.get(f"{BASE_URL}/api/resources/public")
    print_response(response)
    
    # ========================================================================
    # TEST 5: TOKEN INVALIDE
    # ========================================================================
    print_section("TEST 5: ACCÈS AVEC TOKEN INVALIDE")
    
    print("\n📡 Tentative d'accès avec un token falsifié")
    fake_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invalid.token"
    response = requests.get(
        f"{BASE_URL}/api/resources/public",
        headers={"Authorization": f"Bearer {fake_token}"}
    )
    print_response(response)
    
    # ========================================================================
    # RÉSUMÉ
    # ========================================================================
    print_section("RÉSUMÉ DE LA DÉMONSTRATION")
    
    print("""
✅ POINTS DÉMONTRÉS:

1. AUTHENTIFICATION:
   • Les utilisateurs s'authentifient avec username/password
   • Un token JWT est généré avec les claims (user_id, username, role, email)
   • Le token est valide pendant 24 heures

2. AUTORISATION BASÉE SUR LES RÔLES:
   • ADMIN:
     ✓ Accès à toutes les ressources
     ✓ Peut créer, modifier, supprimer
     ✓ Accès à /api/resources/public, /moderate, /admin
     ✓ Accès à /api/users

   • MODERATOR:
     ✓ Accès aux ressources publiques et de modération
     ✓ Accès à /api/resources/public, /moderate
     ✓ Accès à /api/users
     ✗ PAS d'accès aux ressources admin

   • USER:
     ✓ Accès uniquement aux ressources publiques
     ✓ Accès à /api/resources/public
     ✗ PAS d'accès aux ressources de modération ou admin
     ✗ PAS d'accès à /api/users

3. SÉCURITÉ:
   • Tentatives sans token → 401 Unauthorized
   • Tentatives avec token invalide → 401 Invalid Token
   • Tentatives avec rôle insuffisant → 403 Forbidden
   • Les mots de passe sont hashés avec bcrypt
   • Les tokens expirent automatiquement

4. CLAIMS JWT:
   Les claims dans le token permettent de:
   • Identifier l'utilisateur (user_id, username)
   • Vérifier ses permissions (role)
   • Valider l'expiration (exp)
   • Tracer l'émission du token (iat)
""")

if __name__ == "__main__":
    try:
        # Vérifier que l'API est accessible
        response = requests.get(f"{BASE_URL}/")
        if response.status_code != 200:
            print("❌ L'API n'est pas accessible. Assurez-vous qu'elle tourne sur http://localhost:5000")
            exit(1)
        
        main()
        
        print_section("FIN DE LA DÉMONSTRATION")
        print("\n✅ Tous les tests sont terminés!")
        
    except requests.exceptions.ConnectionError:
        print("\n❌ ERREUR: Impossible de se connecter à l'API")
        print("Assurez-vous que l'API Flask tourne sur http://localhost:5000")
        print("Lancez: python app.py")
    except KeyboardInterrupt:
        print("\n\n⚠️  Démonstration interrompue par l'utilisateur")
    except Exception as e:
        print(f"\n❌ ERREUR: {e}")