"""
API Flask de démonstration avec authentification JWT et autorisation basée sur les rôles
Utilise MySQL pour stocker les utilisateurs et les ressources
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import jwt
import datetime
from functools import wraps
import mysql.connector
from mysql.connector import Error
import bcrypt
import os

app = Flask(__name__)
CORS(app)

# Configuration
app.config['SECRET_KEY'] = 'votre-cle-secrete-super-securisee-pour-demo'
app.config['JWT_EXPIRATION_HOURS'] = 24  # Token valide 24h pour la démo

# Configuration MySQL
MYSQL_CONFIG = {
    'host': 'localhost',
    'port': 3307,
    'user': 'root',
    'password': 'root',  # À adapter selon votre config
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

def init_database():
    """Initialise la base de données et les tables"""
    connection = None
    cursor = None
    try:
        # Connexion sans spécifier la base pour la créer
        config = MYSQL_CONFIG.copy()
        config.pop('database', None)
        connection = mysql.connector.connect(**config)
        cursor = connection.cursor()
        
        # Créer la base de données
        cursor.execute("CREATE DATABASE IF NOT EXISTS demo_jwt")
        cursor.execute("USE demo_jwt")
        
        # Table des utilisateurs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(20) NOT NULL,
                email VARCHAR(100),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Table des ressources (pour la démo)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS resources (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                description TEXT,
                created_by VARCHAR(50),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        connection.commit()
        print("✓ Base de données initialisée avec succès")
        
        # Créer des utilisateurs de démo s'ils n'existent pas
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        
        if user_count == 0:
            create_demo_users(connection, cursor)
            create_demo_resources(connection, cursor)
        
    except Error as e:
        print(f"Erreur lors de l'initialisation de la base: {e}")
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

def create_demo_users(connection, cursor):
    """Crée des utilisateurs de démonstration pour chaque rôle"""
    demo_users = [
        ('admin', 'admin123', 'admin', 'admin@demo.com'),
        ('moderator', 'mod123', 'moderator', 'mod@demo.com'),
        ('user', 'user123', 'user', 'user@demo.com')
    ]
    
    for username, password, role, email in demo_users:
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, email) VALUES (%s, %s, %s, %s)",
            (username, password_hash, role, email)
        )
    
    connection.commit()
    print("✓ Utilisateurs de démo créés:")
    print("  - admin / admin123 (rôle: admin)")
    print("  - moderator / mod123 (rôle: moderator)")
    print("  - user / user123 (rôle: user)")

def create_demo_resources(connection, cursor):
    """Crée des ressources de démonstration"""
    demo_resources = [
        ('Ressource Publique', 'Accessible par tous les utilisateurs authentifiés', 'admin'),
        ('Ressource Modérateur', 'Accessible uniquement par modérateurs et admins', 'admin'),
        ('Ressource Admin', 'Accessible uniquement par les administrateurs', 'admin'),
    ]
    
    for name, description, created_by in demo_resources:
        cursor.execute(
            "INSERT INTO resources (name, description, created_by) VALUES (%s, %s, %s)",
            (name, description, created_by)
        )
    
    connection.commit()
    print("✓ Ressources de démo créées")

# ============================================================================
# DÉCORATEURS D'AUTHENTIFICATION ET D'AUTORISATION
# ============================================================================

def token_required(f):
    """Décorateur pour vérifier qu'un token JWT valide est présent"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Le token est dans le header Authorization
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            try:
                token = auth_header.split(" ")[1]  # Format: "Bearer <token>"
            except IndexError:
                return jsonify({'message': 'Format de token invalide'}), 401
        
        if not token:
            return jsonify({'message': 'Token manquant'}), 401
        
        try:
            # Décoder le token
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = {
                'user_id': data['user_id'],
                'username': data['username'],
                'role': data['role']
            }
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token expiré'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Token invalide'}), 401
        
        return f(current_user, *args, **kwargs)
    
    return decorated

def role_required(allowed_roles):
    """Décorateur pour vérifier que l'utilisateur a le bon rôle"""
    def decorator(f):
        @wraps(f)
        def decorated_function(current_user, *args, **kwargs):
            if current_user['role'] not in allowed_roles:
                return jsonify({
                    'message': f'Accès refusé. Rôles autorisés: {", ".join(allowed_roles)}',
                    'your_role': current_user['role']
                }), 403
            return f(current_user, *args, **kwargs)
        return decorated_function
    return decorator

# ============================================================================
# ROUTES D'AUTHENTIFICATION
# ============================================================================

@app.route('/api/auth/login', methods=['POST'])
def login():
    """
    Authentifie un utilisateur et retourne un JWT
    Body: {"username": "admin", "password": "admin123"}
    """
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'message': 'Username et password requis'}), 400
    
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion à la base de données'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE username = %s", (data['username'],))
        user = cursor.fetchone()
        
        if not user:
            return jsonify({'message': 'Utilisateur non trouvé'}), 401
        
        # Vérifier le mot de passe
        if not bcrypt.checkpw(data['password'].encode('utf-8'), user['password_hash'].encode('utf-8')):
            return jsonify({'message': 'Mot de passe incorrect'}), 401
        
        # Créer le token JWT avec les claims
        token_payload = {
            'user_id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'email': user['email'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=app.config['JWT_EXPIRATION_HOURS']),
            'iat': datetime.datetime.utcnow()
        }
        
        token = jwt.encode(token_payload, app.config['SECRET_KEY'], algorithm="HS256")
        
        return jsonify({
            'message': 'Connexion réussie',
            'token': token,
            'user': {
                'id': user['id'],
                'username': user['username'],
                'role': user['role'],
                'email': user['email']
            },
            'token_expires_in': f"{app.config['JWT_EXPIRATION_HOURS']} heures"
        }), 200
        
    except Error as e:
        return jsonify({'message': f'Erreur de base de données: {str(e)}'}), 500
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/auth/verify', methods=['GET'])
@token_required
def verify_token(current_user):
    """Vérifie et décode un token JWT"""
    return jsonify({
        'message': 'Token valide',
        'user': current_user
    }), 200

# ============================================================================
# ROUTES ACCESSIBLES À TOUS LES UTILISATEURS AUTHENTIFIÉS
# ============================================================================

@app.route('/api/resources/public', methods=['GET'])
@token_required
def get_public_resources(current_user):
    """Accessible par tous les utilisateurs authentifiés (admin, moderator, user)"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 1")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource publique accessible',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# ROUTES ACCESSIBLES AUX MODÉRATEURS ET ADMINS
# ============================================================================

@app.route('/api/resources/moderate', methods=['GET'])
@token_required
@role_required(['moderator', 'admin'])
def get_moderate_resources(current_user):
    """Accessible uniquement par les modérateurs et admins"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 2")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource de modération accessible',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/users', methods=['GET'])
@token_required
@role_required(['moderator', 'admin'])
def list_users(current_user):
    """Liste tous les utilisateurs - réservé aux modérateurs et admins"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT id, username, role, email, created_at FROM users")
        users = cursor.fetchall()
        
        return jsonify({
            'message': 'Liste des utilisateurs',
            'accessed_by': current_user,
            'count': len(users),
            'users': users
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# ROUTES ACCESSIBLES UNIQUEMENT AUX ADMINS
# ============================================================================

@app.route('/api/resources/admin', methods=['GET'])
@token_required
@role_required(['admin'])
def get_admin_resources(current_user):
    """Accessible uniquement par les administrateurs"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT * FROM resources WHERE id = 3")
        resource = cursor.fetchone()
        
        return jsonify({
            'message': 'Ressource admin accessible',
            'accessed_by': current_user,
            'resource': resource
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@token_required
@role_required(['admin'])
def delete_user(current_user, user_id):
    """Supprime un utilisateur - réservé aux admins"""
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor()
        cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))
        connection.commit()
        
        if cursor.rowcount == 0:
            return jsonify({'message': 'Utilisateur non trouvé'}), 404
        
        return jsonify({
            'message': f'Utilisateur {user_id} supprimé',
            'deleted_by': current_user
        }), 200
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

@app.route('/api/resources', methods=['POST'])
@token_required
@role_required(['admin'])
def create_resource(current_user):
    """Crée une nouvelle ressource - réservé aux admins"""
    data = request.get_json()
    
    if not data or not data.get('name'):
        return jsonify({'message': 'Le nom de la ressource est requis'}), 400
    
    connection = get_db_connection()
    if not connection:
        return jsonify({'message': 'Erreur de connexion'}), 500
    
    try:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO resources (name, description, created_by) VALUES (%s, %s, %s)",
            (data['name'], data.get('description', ''), current_user['username'])
        )
        connection.commit()
        
        return jsonify({
            'message': 'Ressource créée avec succès',
            'resource_id': cursor.lastrowid,
            'created_by': current_user
        }), 201
        
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

# ============================================================================
# ROUTE D'INFORMATION
# ============================================================================

@app.route('/', methods=['GET'])
def home():
    """Route d'accueil avec informations sur l'API"""
    return jsonify({
        'message': 'API de démonstration JWT avec autorisation basée sur les rôles',
        'version': '1.0',
        'endpoints': {
            'auth': {
                'POST /api/auth/login': 'Connexion et obtention du JWT',
                'GET /api/auth/verify': 'Vérification du token'
            },
            'public': {
                'GET /api/resources/public': 'Ressources accessibles par tous (user, moderator, admin)'
            },
            'moderator': {
                'GET /api/resources/moderate': 'Ressources modérateur (moderator, admin)',
                'GET /api/users': 'Liste des utilisateurs (moderator, admin)'
            },
            'admin': {
                'GET /api/resources/admin': 'Ressources admin (admin uniquement)',
                'POST /api/resources': 'Créer une ressource (admin uniquement)',
                'DELETE /api/users/<id>': 'Supprimer un utilisateur (admin uniquement)'
            }
        },
        'demo_users': {
            'admin': {'username': 'admin', 'password': 'admin123', 'role': 'admin'},
            'moderator': {'username': 'moderator', 'password': 'mod123', 'role': 'moderator'},
            'user': {'username': 'user', 'password': 'user123', 'role': 'user'}
        }
    }), 200

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("=" * 60)
    print("Initialisation de l'API de démonstration JWT...")
    print("=" * 60)
    init_database()
    print("=" * 60)
    print("Démarrage du serveur Flask sur http://localhost:5000")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=5000)