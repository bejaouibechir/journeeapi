"""
Serveur OAuth - Démo Simple
Gère l'authentification et délivre des access tokens
Port: 5001
"""

print("=" * 60)
print("🚀 DÉMARRAGE DU SCRIPT OAUTH SERVER")
print("=" * 60)

from flask import Flask, request, jsonify, redirect
from flask_cors import CORS
import secrets
import datetime
import mysql.connector
from mysql.connector import Error
import bcrypt
import hashlib

print("✅ Imports chargés avec succès")

app = Flask(__name__)
CORS(app)

# Configuration
app.config['SECRET_KEY'] = 'oauth-server-secret-key'
app.config['TOKEN_EXPIRATION_SECONDS'] = 3600  # 1 heure

# Configuration MySQL (même base que la démo JWT)
MYSQL_CONFIG = {
    'host': 'localhost',
    'port': 3307,
    'user': 'root',
    'password': 'root',  # À adapter selon votre config
    'database': 'demo_jwt'
}

print(f"📊 Configuration MySQL: {MYSQL_CONFIG['host']}:{MYSQL_CONFIG['port']}")

# Stockage en mémoire des tokens et codes d'autorisation
# En production, utilisez Redis ou la base de données
ACCESS_TOKENS = {}  # {token: {user_id, username, role, expires_at}}
AUTHORIZATION_CODES = {}  # {code: {user_id, client_id, redirect_uri, expires_at}}
CLIENTS = {
    'demo-client-id': {
        'client_secret': 'demo-client-secret',
        'redirect_uris': ['http://localhost:5002/callback', 'http://localhost:3000/callback']
    }
}

# ============================================================================
# CONNEXION BASE DE DONNÉES
# ============================================================================

def get_db_connection():
    """Crée une connexion à la base de données MySQL"""
    try:
        connection = mysql.connector.connect(**MYSQL_CONFIG)
        return connection
    except Error as e:
        print(f"❌ Erreur de connexion à MySQL: {e}")
        return None

def init_oauth_tables():
    """Initialise les tables OAuth dans la base de données"""
    print("🔧 Tentative de connexion à MySQL pour initialiser les tables...")
    connection = get_db_connection()
    if not connection:
        print("❌ Impossible de se connecter à la base de données")
        return
    
    try:
        cursor = connection.cursor()
        
        # Table pour stocker les tokens (optionnel, on utilise la mémoire pour la démo)
        print("📝 Création de la table oauth_tokens...")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS oauth_tokens (
                id INT AUTO_INCREMENT PRIMARY KEY,
                token VARCHAR(255) UNIQUE NOT NULL,
                user_id INT NOT NULL,
                client_id VARCHAR(100),
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        
        # Table pour les codes d'autorisation (optionnel)
        print("📝 Création de la table oauth_codes...")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS oauth_codes (
                id INT AUTO_INCREMENT PRIMARY KEY,
                code VARCHAR(255) UNIQUE NOT NULL,
                user_id INT NOT NULL,
                client_id VARCHAR(100),
                redirect_uri TEXT,
                expires_at TIMESTAMP NOT NULL,
                used BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        
        connection.commit()
        print("✅ Tables OAuth initialisées avec succès")
        
    except Error as e:
        print(f"❌ Erreur lors de l'initialisation des tables: {e}")
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# UTILITAIRES
# ============================================================================

def generate_token():
    """Génère un token aléatoire sécurisé"""
    return secrets.token_urlsafe(32)

def generate_code():
    """Génère un code d'autorisation"""
    return secrets.token_urlsafe(24)

def verify_client(client_id, client_secret=None):
    """Vérifie les credentials du client"""
    if client_id not in CLIENTS:
        return False
    if client_secret and CLIENTS[client_id]['client_secret'] != client_secret:
        return False
    return True

def verify_redirect_uri(client_id, redirect_uri):
    """Vérifie que l'URI de redirection est autorisée"""
    return redirect_uri in CLIENTS[client_id]['redirect_uris']

# ============================================================================
# ÉTAPE 1: DEMANDE D'AUTORISATION (Authorization Request)
# ============================================================================

@app.route('/oauth/authorize', methods=['GET', 'POST'])
def authorize():
    """
    Endpoint d'autorisation OAuth
    GET: Affiche la page de login/consentement
    POST: Traite le login et génère le code d'autorisation
    """
    
    if request.method == 'GET':
        # Récupérer les paramètres de la requête
        client_id = request.args.get('client_id')
        redirect_uri = request.args.get('redirect_uri')
        response_type = request.args.get('response_type', 'code')
        state = request.args.get('state', '')
        
        # Validation
        if not client_id or not redirect_uri:
            return jsonify({'error': 'invalid_request', 'message': 'client_id et redirect_uri requis'}), 400
        
        if not verify_client(client_id):
            return jsonify({'error': 'invalid_client', 'message': 'Client non reconnu'}), 401
        
        if not verify_redirect_uri(client_id, redirect_uri):
            return jsonify({'error': 'invalid_request', 'message': 'redirect_uri non autorisé'}), 400
        
        # En production, afficher une vraie page HTML de login
        # Pour la démo, retourner les informations
        return jsonify({
            'message': 'Page de login OAuth',
            'instructions': 'Envoyez un POST à ce endpoint avec username et password',
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'state': state
        }), 200
    
    elif request.method == 'POST':
        # Traiter le login
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        client_id = data.get('client_id')
        redirect_uri = data.get('redirect_uri')
        state = data.get('state', '')
        
        if not all([username, password, client_id, redirect_uri]):
            return jsonify({'error': 'invalid_request', 'message': 'Paramètres manquants'}), 400
        
        # Vérifier les credentials
        connection = get_db_connection()
        if not connection:
            return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
        
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
            user = cursor.fetchone()
            
            if not user or not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                return jsonify({'error': 'access_denied', 'message': 'Credentials invalides'}), 401
            
            # Générer le code d'autorisation
            code = generate_code()
            expires_at = datetime.datetime.utcnow() + datetime.timedelta(minutes=10)
            
            AUTHORIZATION_CODES[code] = {
                'user_id': user['id'],
                'username': user['username'],
                'role': user['role'],
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'expires_at': expires_at
            }
            
            # Construire l'URL de redirection avec le code
            redirect_url = f"{redirect_uri}?code={code}"
            if state:
                redirect_url += f"&state={state}"
            
            return jsonify({
                'message': 'Autorisation accordée',
                'redirect_url': redirect_url,
                'code': code,
                'expires_in': 600  # 10 minutes
            }), 200
            
        finally:
            if connection.is_connected():
                cursor.close()
                connection.close()

# ============================================================================
# ÉTAPE 2: ÉCHANGE DU CODE CONTRE UN TOKEN (Token Request)
# ============================================================================

@app.route('/oauth/token', methods=['POST'])
def token():
    """
    Échange un code d'autorisation contre un access token
    Utilise Basic Auth ou client_id/client_secret dans le body
    """
    
    # Récupérer grant_type
    grant_type = request.form.get('grant_type') or request.json.get('grant_type')
    
    if grant_type != 'authorization_code':
        return jsonify({'error': 'unsupported_grant_type', 'message': 'Seul authorization_code est supporté'}), 400
    
    # Récupérer les paramètres
    code = request.form.get('code') or request.json.get('code')
    redirect_uri = request.form.get('redirect_uri') or request.json.get('redirect_uri')
    client_id = request.form.get('client_id') or request.json.get('client_id')
    client_secret = request.form.get('client_secret') or request.json.get('client_secret')
    
    # Vérifier les paramètres requis
    if not all([code, redirect_uri, client_id, client_secret]):
        return jsonify({'error': 'invalid_request', 'message': 'Paramètres manquants'}), 400
    
    # Vérifier le client
    if not verify_client(client_id, client_secret):
        return jsonify({'error': 'invalid_client', 'message': 'Client invalide'}), 401
    
    # Vérifier le code
    if code not in AUTHORIZATION_CODES:
        return jsonify({'error': 'invalid_grant', 'message': 'Code invalide ou expiré'}), 400
    
    code_data = AUTHORIZATION_CODES[code]
    
    # Vérifier l'expiration
    if datetime.datetime.utcnow() > code_data['expires_at']:
        del AUTHORIZATION_CODES[code]
        return jsonify({'error': 'invalid_grant', 'message': 'Code expiré'}), 400
    
    # Vérifier que le client_id et redirect_uri correspondent
    if code_data['client_id'] != client_id or code_data['redirect_uri'] != redirect_uri:
        return jsonify({'error': 'invalid_grant', 'message': 'Paramètres incohérents'}), 400
    
    # Générer l'access token
    access_token = generate_token()
    expires_at = datetime.datetime.utcnow() + datetime.timedelta(seconds=app.config['TOKEN_EXPIRATION_SECONDS'])
    
    ACCESS_TOKENS[access_token] = {
        'user_id': code_data['user_id'],
        'username': code_data['username'],
        'role': code_data['role'],
        'client_id': client_id,
        'expires_at': expires_at
    }
    
    # Supprimer le code (usage unique)
    del AUTHORIZATION_CODES[code]
    
    return jsonify({
        'access_token': access_token,
        'token_type': 'Bearer',
        'expires_in': app.config['TOKEN_EXPIRATION_SECONDS'],
        'scope': 'read write'
    }), 200

# ============================================================================
# ÉTAPE 3: VÉRIFICATION DU TOKEN (Token Introspection)
# ============================================================================

@app.route('/oauth/introspect', methods=['POST'])
def introspect():
    """
    Endpoint pour vérifier un access token
    Utilisé par le Resource Server pour valider les tokens
    """
    
    token = request.form.get('token') or request.json.get('token')
    
    if not token:
        return jsonify({'active': False}), 200
    
    if token not in ACCESS_TOKENS:
        return jsonify({'active': False}), 200
    
    token_data = ACCESS_TOKENS[token]
    
    # Vérifier l'expiration
    if datetime.datetime.utcnow() > token_data['expires_at']:
        del ACCESS_TOKENS[token]
        return jsonify({'active': False}), 200
    
    # Token valide
    return jsonify({
        'active': True,
        'user_id': token_data['user_id'],
        'username': token_data['username'],
        'role': token_data['role'],
        'client_id': token_data['client_id'],
        'exp': int(token_data['expires_at'].timestamp())
    }), 200

# ============================================================================
# ENDPOINTS D'INFORMATION
# ============================================================================

@app.route('/', methods=['GET'])
def home():
    """Page d'accueil du serveur OAuth"""
    return jsonify({
        'message': 'Serveur OAuth - Démo Simple',
        'version': '1.0',
        'endpoints': {
            'GET /oauth/authorize': 'Demande d\'autorisation (étape 1)',
            'POST /oauth/authorize': 'Login et génération du code (étape 1)',
            'POST /oauth/token': 'Échange code contre token (étape 2)',
            'POST /oauth/introspect': 'Vérification du token (étape 3)',
            'GET /oauth/clients': 'Liste des clients enregistrés (démo)'
        },
        'flow': {
            '1': 'Client → GET /oauth/authorize?client_id=...&redirect_uri=...',
            '2': 'User → POST /oauth/authorize avec username/password',
            '3': 'OAuth → Retourne code d\'autorisation',
            '4': 'Client → POST /oauth/token avec code',
            '5': 'OAuth → Retourne access_token',
            '6': 'Client → Utilise access_token pour accéder aux resources'
        }
    }), 200

@app.route('/oauth/clients', methods=['GET'])
def list_clients():
    """Liste les clients OAuth enregistrés (pour la démo uniquement)"""
    return jsonify({
        'clients': [
            {
                'client_id': 'demo-client-id',
                'redirect_uris': CLIENTS['demo-client-id']['redirect_uris'],
                'note': 'Pour obtenir le client_secret, contactez l\'admin (démo: demo-client-secret)'
            }
        ]
    }), 200

@app.route('/oauth/debug/tokens', methods=['GET'])
def debug_tokens():
    """Affiche les tokens actifs (DÉMO UNIQUEMENT - NE PAS UTILISER EN PRODUCTION)"""
    active_tokens = {}
    now = datetime.datetime.utcnow()
    
    for token, data in ACCESS_TOKENS.items():
        if data['expires_at'] > now:
            active_tokens[token[:20] + '...'] = {
                'username': data['username'],
                'role': data['role'],
                'expires_at': data['expires_at'].isoformat()
            }
    
    return jsonify({
        'warning': 'Endpoint de debug - NE PAS UTILISER EN PRODUCTION',
        'active_tokens_count': len(active_tokens),
        'tokens': active_tokens
    }), 200

# ============================================================================
# MAIN
# ============================================================================

print("✅ Toutes les fonctions et routes sont définies")

if __name__ == '__main__':
    print("=" * 60)
    print("🏁 Entrée dans __main__")
    print("=" * 60)
    print("Initialisation du Serveur OAuth...")
    print("=" * 60)
    
    init_oauth_tables()
    
    print("=" * 60)
    print("🚀 Démarrage du serveur Flask sur http://localhost:5001")
    print("=" * 60)
    print("\nClient de démo:")
    print("  client_id: demo-client-id")
    print("  client_secret: demo-client-secret")
    print("  redirect_uris: http://localhost:5002/callback")
    print("=" * 60)
    
    app.run(debug=True, host='0.0.0.0', port=5001)