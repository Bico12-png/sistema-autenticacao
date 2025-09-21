from flask import Blueprint, jsonify, request, session
from src.models.user import User, AdminUser, db
from datetime import datetime, timedelta
from functools import wraps

user_bp = Blueprint('user', __name__)

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_id' not in session:
            return jsonify({'error': 'Acesso negado. Login administrativo necessário.'}), 401
        return f(*args, **kwargs)
    return decorated_function

def cleanup_expired_users():
    """Remove usuários que expiraram há mais de 1 dia"""
    expired_users = User.query.filter(
        User.expires_at < (datetime.utcnow() - timedelta(days=1))
    ).all()
    for user in expired_users:
        db.session.delete(user)
    db.session.commit()

# Rotas de autenticação administrativa
@user_bp.route('/admin/login', methods=['POST'])
def admin_login():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username e password são obrigatórios'}), 400
    
    admin = AdminUser.query.filter_by(username=username).first()
    if admin and admin.check_password(password):
        session['admin_id'] = admin.id
        return jsonify({'message': 'Login administrativo realizado com sucesso', 'admin': admin.to_dict()})
    
    return jsonify({'error': 'Credenciais inválidas'}), 401

@user_bp.route('/admin/logout', methods=['POST'])
@admin_required
def admin_logout():
    session.pop('admin_id', None)
    return jsonify({'message': 'Logout realizado com sucesso'})

@user_bp.route('/admin/status', methods=['GET'])
def admin_status():
    if 'admin_id' in session:
        admin = AdminUser.query.get(session['admin_id'])
        return jsonify({'logged_in': True, 'admin': admin.to_dict() if admin else None})
    return jsonify({'logged_in': False})

# Rotas de autenticação de usuários (para cliente C#)
@user_bp.route('/auth/login', methods=['POST'])
def user_login():
    cleanup_expired_users()
    
    data = request.json
    username = data.get('username')
    password = data.get('password')
    hwid = data.get('hwid')
    
    if not username or not password or not hwid:
        return jsonify({'error': 'Username, password e HWID são obrigatórios'}), 400
    
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'Usuário não encontrado'}), 404
    
    if not user.check_password(password):
        return jsonify({'error': 'Senha incorreta'}), 401
    
    if not user.can_login():
        if user.is_expired():
            return jsonify({'error': 'Usuário expirado'}), 403
        elif user.is_paused:
            return jsonify({'error': 'Usuário pausado'}), 403
        else:
            return jsonify({'error': 'Usuário inativo'}), 403
    
    # Verificar HWID
    if user.hwid and user.hwid != hwid:
        return jsonify({'error': 'HWID não autorizado para este usuário'}), 403
    
    # Registrar login
    user.record_login(hwid)
    db.session.commit()
    
    return jsonify({
        'message': 'Login realizado com sucesso',
        'user': user.to_dict()
    })

# Rotas de gerenciamento de usuários
@user_bp.route('/users', methods=['GET'])
@admin_required
def get_users():
    cleanup_expired_users()
    users = User.query.all()
    return jsonify([user.to_dict() for user in users])

@user_bp.route('/users', methods=['POST'])
@admin_required
def create_user():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    duration_type = data.get('duration_type', 'days')  # 'days' ou 'hours'
    duration_value = data.get('duration_value', 1)
    
    if not username or not password:
        return jsonify({'error': 'Username e password são obrigatórios'}), 400
    
    # Verificar se usuário já existe
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Usuário já existe'}), 400
    
    # Calcular data de expiração
    if duration_type == 'hours':
        expires_at = datetime.utcnow() + timedelta(hours=duration_value)
    else:
        expires_at = datetime.utcnow() + timedelta(days=duration_value)
    
    user = User(username=username, expires_at=expires_at)
    user.set_password(password)
    
    db.session.add(user)
    db.session.commit()
    
    return jsonify(user.to_dict()), 201

@user_bp.route('/users/random', methods=['POST'])
@admin_required
def create_random_user():
    data = request.json
    duration_type = data.get('duration_type', 'days')  # 'days' ou 'hours'
    duration_value = data.get('duration_value', 1)
    
    # Gerar credenciais aleatórias
    username, password = User.generate_random_credentials()
    
    # Garantir que o username é único
    while User.query.filter_by(username=username).first():
        username, password = User.generate_random_credentials()
    
    # Calcular data de expiração
    if duration_type == 'hours':
        expires_at = datetime.utcnow() + timedelta(hours=duration_value)
    else:
        expires_at = datetime.utcnow() + timedelta(days=duration_value)
    
    user = User(username=username, expires_at=expires_at)
    user.set_password(password)
    
    db.session.add(user)
    db.session.commit()
    
    result = user.to_dict()
    result['plain_password'] = password  # Retornar senha em texto claro apenas na criação
    
    return jsonify(result), 201

@user_bp.route('/users/search', methods=['GET'])
@admin_required
def search_user():
    username = request.args.get('username')
    if not username:
        return jsonify({'error': 'Username é obrigatório'}), 400
    
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'Usuário não encontrado'}), 404
    
    return jsonify(user.to_dict())

@user_bp.route('/users/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({'message': 'Usuário deletado com sucesso'})

@user_bp.route('/users/delete-all', methods=['DELETE'])
@admin_required
def delete_all_users():
    User.query.delete()
    db.session.commit()
    return jsonify({'message': 'Todos os usuários foram deletados'})

# Rotas de gerenciamento de HWID
@user_bp.route('/users/<int:user_id>/reset-hwid', methods=['POST'])
@admin_required
def reset_user_hwid(user_id):
    user = User.query.get_or_404(user_id)
    user.hwid = None
    db.session.commit()
    return jsonify({'message': 'HWID resetado com sucesso', 'user': user.to_dict()})

@user_bp.route('/users/reset-all-hwid', methods=['POST'])
@admin_required
def reset_all_hwid():
    users = User.query.all()
    for user in users:
        user.hwid = None
    db.session.commit()
    return jsonify({'message': f'HWID resetado para {len(users)} usuários'})

# Rotas de pausa/ativação
@user_bp.route('/users/<int:user_id>/pause', methods=['POST'])
@admin_required
def pause_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_paused = True
    db.session.commit()
    return jsonify({'message': 'Usuário pausado com sucesso', 'user': user.to_dict()})

@user_bp.route('/users/<int:user_id>/unpause', methods=['POST'])
@admin_required
def unpause_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_paused = False
    db.session.commit()
    return jsonify({'message': 'Usuário despausado com sucesso', 'user': user.to_dict()})

@user_bp.route('/users/pause-all', methods=['POST'])
@admin_required
def pause_all_users():
    users = User.query.all()
    for user in users:
        user.is_paused = True
    db.session.commit()
    return jsonify({'message': f'{len(users)} usuários pausados'})

@user_bp.route('/users/unpause-all', methods=['POST'])
@admin_required
def unpause_all_users():
    users = User.query.all()
    for user in users:
        user.is_paused = False
    db.session.commit()
    return jsonify({'message': f'{len(users)} usuários despausados'})

# Rotas de logs e estatísticas
@user_bp.route('/logs/active-users', methods=['GET'])
@admin_required
def get_active_users():
    cleanup_expired_users()
    active_users = User.query.filter_by(is_active=True, is_paused=False).filter(
        User.expires_at > datetime.utcnow()
    ).all()
    return jsonify([user.to_dict() for user in active_users])

@user_bp.route('/logs/stats', methods=['GET'])
@admin_required
def get_stats():
    cleanup_expired_users()
    total_users = User.query.count()
    active_users = User.query.filter_by(is_active=True, is_paused=False).filter(
        User.expires_at > datetime.utcnow()
    ).count()
    paused_users = User.query.filter_by(is_paused=True).count()
    expired_users = User.query.filter(User.expires_at <= datetime.utcnow()).count()
    
    return jsonify({
        'total_users': total_users,
        'active_users': active_users,
        'paused_users': paused_users,
        'expired_users': expired_users
    })
