"""
Serveur de Resources - Démo OAuth
Vérifie les tokens auprès du serveur OAuth et sert les ressources protégées
Port: 5002
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import mysql.connector
from mysql.connector import Error
from functools import wraps

app = Flask(__name__)
CORS(app)

# Configuration
OAUTH_SERVER_URL = 'http://localhost:5001'
OAUTH_INTROSPECT_ENDPOINT = f'{OAUTH_SERVER_URL}/oauth/introspect'

# Configuration MySQL (même base)
MYSQL_CONFIG = {
    'host': 'localhost',
    'port': 3307,
    'user': 'root',
    'password': 'root',
    'database': 'demo_jwt'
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
        print(f"Erreur de connexion à MySQL: {e}")
        return None

# ============================================================================
# MIDDLEWARE D'AUTHENTIFICATION OAUTH
# ============================================================================

def oauth_required(f):
    """
    Décorateur pour protéger les endpoints avec OAuth
    Vérifie le token auprès du serveur OAuth
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        # Récupérer le token du header Authorization
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({
                'error': 'unauthorized',
                'message': 'Token manquant. Header Authorization requis.'
            }), 401
        
        # Extraire le token
        try:
            token_type, token = auth_header.split(' ')
            if token_type.lower() != 'bearer':
                return jsonify({
                    'error': 'invalid_token',
                    'message': 'Type de token invalide. Utilisez Bearer.'
                }), 401
        except ValueError:
            return jsonify({
                'error': 'invalid_request',
                'message': 'Format du header Authorization invalide.'
            }), 401
        
        # Vérifier le token auprès du serveur OAuth (ÉTAPE 4 du schéma)
        try:
            response = requests.post(
                OAUTH_INTROSPECT_ENDPOINT,
                json={'token': token},
                timeout=5
            )
            
            if response.status_code != 200:
                return jsonify({
                    'error': 'server_error',
                    'message': 'Erreur lors de la vérification du token'
                }), 500
            
            token_info = response.json()
            
            # Vérifier que le token est actif (ÉTAPE 5 du schéma)
            if not token_info.get('active'):
                return jsonify({
                    'error': 'invalid_token',
                    'message': 'Token invalide ou expiré'
                }), 401
            
            # Ajouter les infos du token à la requête
            current_user = {
                'user_id': token_info.get('user_id'),
                'username': token_info.get('username'),
                'role': token_info.get('role'),
                'client_id': token_info.get('client_id')
            }
            
            return f(current_user, *args, **kwargs)
            
        except requests.exceptions.RequestException as e:
            return jsonify({
                'error': 'server_error',
                'message': f'Impossible de contacter le serveur OAuth: {str(e)}'
            }), 500
    
    return decorated

def role_required(allowed_roles):
    """Décorateur pour vérifier le rôle de l'utilisateur"""
    def decorator(f):
        @wraps(f)
        def decorated_function(current_user, *args, **kwargs):
            if current_user['role'] not in allowed_roles:
                return jsonify({
                    'error': 'forbidden',
                    'message': f'Accès refusé. Rôles autorisés: {", ".join(allowed_roles)}',
                    'your_role': current_user['role']
                }), 403
            return f(current_user, *args, **kwargs)
        return decorated_function
    return decorator

# ============================================================================
# ENDPOINT DE CALLBACK (Simulation client)
# ============================================================================

@app.route('/callback', methods=['GET'])
def oauth_callback():
    """
    Endpoint de callback OAuth (simulation d'un client)
    Reçoit le code d'autorisation du serveur OAuth
    """
    code = request.args.get('code')
    state = request.args.get('state')
    error = request.args.get('error')
    
    if error:
        return jsonify({
            'error': error,
            'message': 'Erreur lors de l\'autorisation'
        }), 400
    
    if not code:
        return jsonify({
            'error': 'invalid_request',
            'message': 'Code d\'autorisation manquant'
        }), 400
    
    return jsonify({
        'message': 'Code d\'autorisation reçu',
        'code': code,
        'state': state,
        'next_step': 'Échangez ce code contre un access_token via POST /oauth/token sur le serveur OAuth'
    }), 200

# ============================================================================
# ENDPOINTS PROTÉGÉS PAR OAUTH
# ============================================================================

@app.route('/resources/public', methods=['GET'])
@oauth_required
def get_public_resource(current_user):
    """
    Ressource publique - accessible par tous les utilisateurs authentifiés
    ÉTAPE 6 du schéma: Retour de la réponse
    """
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 1")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource publique accessible via OAuth',
            'accessed_by': current_user,
            'resource': resource,
            'oauth_flow': 'Vous avez utilisé un token OAuth pour accéder à cette ressource'
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/resources/moderate', methods=['GET'])
@oauth_required
@role_required(['moderator', 'admin'])
def get_moderate_resource(current_user):
    """Ressource de modération - moderator et admin uniquement"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 2")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource de modération accessible via OAuth',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/resources/admin', methods=['GET'])
@oauth_required
@role_required(['admin'])
def get_admin_resource(current_user):
    """Ressource admin - admin uniquement"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 3")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource admin accessible via OAuth',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/users', methods=['GET'])
@oauth_required
@role_required(['moderator', 'admin'])
def list_users(current_user):
    """Liste des utilisateurs - moderator et admin"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT id, username, role, email, created_at FROM users")
        users = cursor.fetchall()
        
        return jsonify({
            'message': 'Liste des utilisateurs accessible via OAuth',
            'accessed_by': current_user,
            'count': len(users),
            'users': users
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/resources', methods=['POST'])
@oauth_required
@role_required(['admin'])
def create_resource(current_user):
    """Créer une ressource - admin uniquement"""
    data = request.get_json()
    
    if not data or not data.get('name'):
        return jsonify({'error': 'invalid_request', 'message': 'Le nom est requis'}), 400
    
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO resources (name, description, created_by) VALUES (%s, %s, %s)",
            (data['name'], data.get('description', ''), current_user['username'])
        )
        connection.commit()
        
        return jsonify({
            'message': 'Ressource créée via OAuth',
            'resource_id': cursor.lastrowid,
            'created_by': current_user
        }), 201
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# ENDPOINTS D'INFORMATION
# ============================================================================

@app.route('/', methods=['GET'])
def home():
    """Page d'accueil du serveur de ressources"""
    return jsonify({
        'message': 'Serveur de Resources - Démo OAuth',
        'version': '1.0',
        'oauth_server': OAUTH_SERVER_URL,
        'endpoints': {
            'protected_resources': {
                'GET /resources/public': 'Ressource publique (tous)',
                'GET /resources/moderate': 'Ressource modération (moderator, admin)',
                'GET /resources/admin': 'Ressource admin (admin)',
                'GET /users': 'Liste utilisateurs (moderator, admin)',
                'POST /resources': 'Créer ressource (admin)'
            },
            'oauth': {
                'GET /callback': 'Callback OAuth (simulation client)'
            }
        },
        'usage': {
            '1': 'Obtenez un access_token du serveur OAuth (http://localhost:5001)',
            '2': 'Utilisez le token dans le header: Authorization: Bearer <token>',
            '3': 'Accédez aux ressources protégées'
        }
    }), 200

@app.route('/health', methods=['GET'])
def health():
    """Vérification de l'état du serveur"""
    # Tester la connexion au serveur OAuth
    try:
        response = requests.get(f'{OAUTH_SERVER_URL}/', timeout=2)
        oauth_status = 'connected' if response.status_code == 200 else 'error'
    except:
        oauth_status = 'disconnected'
    
    # Tester la connexion à la BDD
    connection = get_db_connection()
    db_status = 'connected' if connection else 'disconnected'
    if connection and connection.is_connected():
        connection.close()
    
    return jsonify({
        'status': 'healthy',
        'oauth_server': {
            'url': OAUTH_SERVER_URL,
            'status': oauth_status
        },
        'database': {
            'status': db_status
        }
    }), 200

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("=" * 60)
    print("Serveur de Resources démarré sur http://localhost:5002")
    print("=" * 60)
    print(f"Serveur OAuth: {OAUTH_SERVER_URL}")
    print("=" * 60)
    print("\nPour accéder aux ressources:")
    print("1. Obtenez un token du serveur OAuth")
    print("2. Utilisez-le avec: Authorization: Bearer <token>")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=5002)