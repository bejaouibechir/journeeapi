"""
Serveur Flask - Démo API Key
Authentification par clé API avec permissions par niveau
Port: 5000
"""

print("=" * 60)
print("🚀 DÉMARRAGE DU SERVEUR API KEY")
print("=" * 60)

from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
from functools import wraps
import secrets
import datetime

print("✅ Imports chargés avec succès")

app = Flask(__name__)
CORS(app)

# Configuration MySQL
MYSQL_CONFIG = {
    'host': 'localhost',
    'port': 3307,
    'user': 'root',
    'password': 'root',
    'database': 'demo_jwt'
}

print(f"📊 Configuration MySQL: {MYSQL_CONFIG['host']}:{MYSQL_CONFIG['port']}")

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

def init_apikey_tables():
    """Initialise les tables API Key dans la base de données"""
    print("🔧 Initialisation des tables API Key...")
    connection = get_db_connection()
    if not connection:
        print("❌ Impossible de se connecter à la base de données")
        return
    
    try:
        cursor = connection.cursor()
        
        # Table pour stocker les API Keys
        print("📝 Création de la table api_keys...")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id INT AUTO_INCREMENT PRIMARY KEY,
                key_value VARCHAR(64) UNIQUE NOT NULL,
                key_name VARCHAR(100) NOT NULL,
                user_id INT NOT NULL,
                permission_level VARCHAR(20) NOT NULL,
                is_active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used_at TIMESTAMP NULL,
                expires_at TIMESTAMP NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        
        connection.commit()
        print("✅ Tables API Key initialisées avec succès")
        
        # Créer des API Keys de démo
        cursor.execute("SELECT COUNT(*) FROM api_keys")
        key_count = cursor.fetchone()[0]
        
        if key_count == 0:
            create_demo_api_keys(connection, cursor)
        
    except Error as e:
        print(f"❌ Erreur lors de l'initialisation des tables: {e}")
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def create_demo_api_keys(connection, cursor):
    """Crée des API Keys de démonstration"""
    demo_keys = [
        ('admin-demo-key-2024', 'Admin Demo Key', 1, 'admin'),
        ('moderator-demo-key-2024', 'Moderator Demo Key', 2, 'moderator'),
        ('user-demo-key-2024', 'User Demo Key', 3, 'user'),
        ('readonly-demo-key-2024', 'Read-Only Demo Key', 3, 'readonly')
    ]
    
    for key_value, key_name, user_id, permission_level in demo_keys:
        # Vérifier si l'utilisateur existe
        cursor.execute("SELECT id FROM users WHERE id = %s", (user_id,))
        if cursor.fetchone():
            cursor.execute(
                """INSERT INTO api_keys (key_value, key_name, user_id, permission_level) 
                   VALUES (%s, %s, %s, %s)""",
                (key_value, key_name, user_id, permission_level)
            )
    
    connection.commit()
    print("✅ API Keys de démo créées:")
    print("  - admin-demo-key-2024 (niveau: admin)")
    print("  - moderator-demo-key-2024 (niveau: moderator)")
    print("  - user-demo-key-2024 (niveau: user)")
    print("  - readonly-demo-key-2024 (niveau: readonly)")

# ============================================================================
# MIDDLEWARE D'AUTHENTIFICATION API KEY
# ============================================================================

def apikey_required(f):
    """
    Décorateur pour vérifier qu'une API Key valide est présente
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        # Récupérer l'API Key du header
        api_key = request.headers.get('X-API-Key')
        
        if not api_key:
            return jsonify({
                'error': 'missing_api_key',
                'message': 'API Key manquante. Utilisez le header X-API-Key'
            }), 401
        
        # Vérifier l'API Key dans la base de données
        connection = get_db_connection()
        if not connection:
            return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
        
        try:
            cursor = connection.cursor(dictionary=True)
            cursor.execute("""
                SELECT ak.*, u.username, u.role, u.email 
                FROM api_keys ak
                JOIN users u ON ak.user_id = u.id
                WHERE ak.key_value = %s AND ak.is_active = TRUE
            """, (api_key,))
            
            key_data = cursor.fetchone()
            
            if not key_data:
                return jsonify({
                    'error': 'invalid_api_key',
                    'message': 'API Key invalide ou inactive'
                }), 401
            
            # Vérifier l'expiration
            if key_data['expires_at'] and datetime.datetime.now() > key_data['expires_at']:
                return jsonify({
                    'error': 'expired_api_key',
                    'message': 'API Key expirée'
                }), 401
            
            # Mettre à jour la date de dernière utilisation
            cursor.execute(
                "UPDATE api_keys SET last_used_at = NOW() WHERE id = %s",
                (key_data['id'],)
            )
            connection.commit()
            
            # Créer l'objet current_user
            current_user = {
                'user_id': key_data['user_id'],
                'username': key_data['username'],
                'role': key_data['role'],
                'permission_level': key_data['permission_level'],
                'key_name': key_data['key_name'],
                'email': key_data['email']
            }
            
            return f(current_user, *args, **kwargs)
            
        finally:
            if connection.is_connected():
                cursor.close()
                connection.close()
    
    return decorated

def permission_required(required_permissions):
    """Décorateur pour vérifier les permissions"""
    def decorator(f):
        @wraps(f)
        def decorated_function(current_user, *args, **kwargs):
            if current_user['permission_level'] not in required_permissions:
                return jsonify({
                    'error': 'insufficient_permissions',
                    'message': f'Permissions insuffisantes. Requis: {", ".join(required_permissions)}',
                    'your_permission': current_user['permission_level']
                }), 403
            return f(current_user, *args, **kwargs)
        return decorated_function
    return decorator

# ============================================================================
# ENDPOINTS PROTÉGÉS PAR API KEY
# ============================================================================

@app.route('/api/resources/public', methods=['GET'])
@apikey_required
def get_public_resource(current_user):
    """Ressource publique - accessible par tous avec une API Key valide"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 1")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource publique accessible via API Key',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/resources/moderate', methods=['GET'])
@apikey_required
@permission_required(['moderator', 'admin'])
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
            'message': 'Ressource de modération accessible via API Key',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/resources/admin', methods=['GET'])
@apikey_required
@permission_required(['admin'])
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
            'message': 'Ressource admin accessible via API Key',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/users', methods=['GET'])
@apikey_required
@permission_required(['moderator', 'admin'])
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
            'message': 'Liste des utilisateurs accessible via API Key',
            'accessed_by': current_user,
            'count': len(users),
            'users': users
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/resources', methods=['POST'])
@apikey_required
@permission_required(['admin'])
def create_resource(current_user):
    """Créer une ressource - admin uniquement"""
    
    # Read-only ne peut pas créer même avec permission admin
    if current_user['permission_level'] == 'readonly':
        return jsonify({
            'error': 'read_only_key',
            'message': 'Cette API Key est en lecture seule'
        }), 403
    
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
            'message': 'Ressource créée via API Key',
            'resource_id': cursor.lastrowid,
            'created_by': current_user
        }), 201
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# GESTION DES API KEYS
# ============================================================================

@app.route('/api/keys', methods=['GET'])
@apikey_required
@permission_required(['admin'])
def list_api_keys(current_user):
    """Liste toutes les API Keys - admin uniquement"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT ak.id, ak.key_name, ak.permission_level, ak.is_active,
                   ak.created_at, ak.last_used_at, ak.expires_at,
                   u.username
            FROM api_keys ak
            JOIN users u ON ak.user_id = u.id
            ORDER BY ak.created_at DESC
        """)
        keys = cursor.fetchall()
        
        return jsonify({
            'message': 'Liste des API Keys',
            'count': len(keys),
            'keys': keys
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/keys/generate', methods=['POST'])
@apikey_required
@permission_required(['admin'])
def generate_api_key(current_user):
    """Génère une nouvelle API Key - admin uniquement"""
    data = request.get_json()
    
    if not data or not data.get('key_name') or not data.get('user_id') or not data.get('permission_level'):
        return jsonify({
            'error': 'invalid_request',
            'message': 'key_name, user_id et permission_level requis'
        }), 400
    
    # Générer une clé aléatoire sécurisée
    new_key = f"sk-{secrets.token_urlsafe(32)}"
    
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor()
        cursor.execute(
            """INSERT INTO api_keys (key_value, key_name, user_id, permission_level) 
               VALUES (%s, %s, %s, %s)""",
            (new_key, data['key_name'], data['user_id'], data['permission_level'])
        )
        connection.commit()
        
        return jsonify({
            'message': 'API Key générée avec succès',
            'api_key': new_key,
            'key_name': data['key_name'],
            'permission_level': data['permission_level'],
            'warning': 'Sauvegardez cette clé, elle ne sera plus affichée'
        }), 201
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/keys/<int:key_id>/revoke', methods=['DELETE'])
@apikey_required
@permission_required(['admin'])
def revoke_api_key(current_user, key_id):
    """Révoquer une API Key - admin uniquement"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'error': 'server_error', 'message': 'Erreur de connexion BDD'}), 500
    
    try:
        cursor = connection.cursor()
        cursor.execute("UPDATE api_keys SET is_active = FALSE WHERE id = %s", (key_id,))
        connection.commit()
        
        if cursor.rowcount == 0:
            return jsonify({'message': 'API Key non trouvée'}), 404
        
        return jsonify({
            'message': f'API Key {key_id} révoquée',
            'revoked_by': current_user
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# ENDPOINTS D'INFORMATION
# ============================================================================

@app.route('/', methods=['GET'])
def home():
    """Page d'accueil du serveur"""
    return jsonify({
        'message': 'Serveur API - Démo API Key',
        'version': '1.0',
        'authentication': 'API Key (header X-API-Key)',
        'endpoints': {
            'public': {
                'GET /api/resources/public': 'Ressource publique (toutes clés valides)'
            },
            'moderator': {
                'GET /api/resources/moderate': 'Ressource modération (moderator, admin)',
                'GET /api/users': 'Liste utilisateurs (moderator, admin)'
            },
            'admin': {
                'GET /api/resources/admin': 'Ressource admin (admin)',
                'POST /api/resources': 'Créer ressource (admin)',
                'GET /api/keys': 'Liste API Keys (admin)',
                'POST /api/keys/generate': 'Générer API Key (admin)',
                'DELETE /api/keys/<id>/revoke': 'Révoquer API Key (admin)'
            }
        },
        'demo_keys': {
            'admin': 'admin-demo-key-2024',
            'moderator': 'moderator-demo-key-2024',
            'user': 'user-demo-key-2024',
            'readonly': 'readonly-demo-key-2024'
        }
    }), 200

@app.route('/health', methods=['GET'])
def health():
    """Vérification de l'état du serveur"""
    connection = get_db_connection()
    db_status = 'connected' if connection else 'disconnected'
    if connection and connection.is_connected():
        connection.close()
    
    return jsonify({
        'status': 'healthy',
        'database': {
            'status': db_status
        }
    }), 200

# ============================================================================
# MAIN
# ============================================================================

print("✅ Toutes les fonctions et routes sont définies")

if __name__ == '__main__':
    print("=" * 60)
    print("🏁 Entrée dans __main__")
    print("=" * 60)
    print("Initialisation du Serveur API Key...")
    print("=" * 60)
    
    init_apikey_tables()
    
    print("=" * 60)
    print("🚀 Démarrage du serveur Flask sur http://localhost:5000")
    print("=" * 60)
    print("\nAPI Keys de démo:")
    print("  Admin: admin-demo-key-2024")
    print("  Moderator: moderator-demo-key-2024")
    print("  User: user-demo-key-2024")
    print("  Read-Only: readonly-demo-key-2024")
    print("=" * 60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)