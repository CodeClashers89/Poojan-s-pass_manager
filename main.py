from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import base64
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = "secret123"
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///pass.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Generate encryption key for password storage
def generate_encryption_key():
    key = Fernet.generate_key()
    return key

# Initialize encryption
try:
    with open('encryption_key.key', 'rb') as key_file:
        encryption_key = key_file.read()
except FileNotFoundError:
    encryption_key = generate_encryption_key()
    with open('encryption_key.key', 'wb') as key_file:
        key_file.write(encryption_key)

cipher_suite = Fernet(encryption_key)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class PasswordEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    website = db.Column(db.String(200), nullable=False)
    username = db.Column(db.String(200))
    email = db.Column(db.String(200))
    password = db.Column(db.String(500), nullable=False)
    notes = db.Column(db.Text)

# Create tables
with app.app_context():
    db.create_all()

# Login required decorator
def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route("/")
def home():
    # Clear any existing session when visiting home
    session.clear()
    return render_template("intro.html")

@app.route("/intro")
def intro():
    # Clear any existing session when visiting intro
    session.clear()
    return render_template("intro.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    # Only redirect to dashboard if there's a valid session
    if 'user_id' in session:
        # Verify the user still exists in database
        user = User.query.get(session['user_id'])
        if user:
            return redirect(url_for('dashboard'))
        else:
            # User doesn't exist anymore, clear session
            session.clear()
    
    if request.method == "POST":
        email = request.form['email']
        password = request.form['password']
        
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password. Please try again.', 'error')
    
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    # Only redirect to dashboard if there's a valid session
    if 'user_id' in session:
        # Verify the user still exists in database
        user = User.query.get(session['user_id'])
        if user:
            return redirect(url_for('dashboard'))
        else:
            # User doesn't exist anymore, clear session
            session.clear()
    
    if request.method == "POST":
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        
        # Check if user already exists
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            flash('User with this email already exists!', 'error')
            return render_template("login.html", show_register=True)
        
        hashed_password = generate_password_hash(password)
        new_user = User(username=username, email=email, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        
        session['user_id'] = new_user.id
        session['username'] = new_user.username
        flash('Registration successful! Welcome to PassLock Manager.', 'success')
        return redirect(url_for('dashboard'))
    
    # GET request - show registration form
    return render_template("login.html", show_register=True)

@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session['user_id']
    user = User.query.get_or_404(user_id)
    password_entries = PasswordEntry.query.filter_by(user_id=user_id).all()
    
    # Don't decrypt passwords for display - they'll be shown with hide/show toggle
    for entry in password_entries:
        entry.password = "••••••••"  # Show dots instead of actual password
            
    return render_template("dashboard.html", user=user, password_entries=password_entries)

@app.route("/add_password", methods=["POST"])
@login_required
def add_password():
    if request.method == "POST":
        website = request.form['website']
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        notes = request.form['notes']
        
        # Encrypt the password before storing
        encrypted_password = cipher_suite.encrypt(password.encode()).decode()
        
        new_entry = PasswordEntry(
            user_id=session['user_id'],
            website=website,
            username=username,
            email=email,
            password=encrypted_password,
            notes=notes
        )
        
        db.session.add(new_entry)
        db.session.commit()
        
        flash('Password saved successfully!', 'success')
        return redirect(url_for('dashboard'))

@app.route("/edit_password/<int:password_id>", methods=["GET", "POST"])
@login_required
def edit_password(password_id):
    entry = PasswordEntry.query.get_or_404(password_id)
    
    # Check if the entry belongs to the current user
    if entry.user_id != session['user_id']:
        flash('You do not have permission to edit this entry.', 'error')
        return redirect(url_for('dashboard'))
    
    if request.method == "POST":
        entry.website = request.form['website']
        entry.username = request.form['username']
        entry.email = request.form['email']
        entry.notes = request.form['notes']
        
        # Only update password if it was changed
        new_password = request.form['password']
        if new_password and new_password != "••••••••":
            entry.password = cipher_suite.encrypt(new_password.encode()).decode()
        
        db.session.commit()
        flash('Password updated successfully!', 'success')
        return redirect(url_for('dashboard'))
    
    # Decrypt password for editing
    try:
        decrypted_password = cipher_suite.decrypt(entry.password.encode()).decode()
    except:
        decrypted_password = entry.password
    
    return render_template("edit_password.html", entry=entry, decrypted_password=decrypted_password)

@app.route("/get_password/<int:password_id>")
@login_required
def get_password(password_id):
    entry = PasswordEntry.query.get_or_404(password_id)
    
    # Check if the entry belongs to the current user
    if entry.user_id != session['user_id']:
        return "Unauthorized", 403
    
    try:
        decrypted_password = cipher_suite.decrypt(entry.password.encode()).decode()
        return decrypted_password
    except:
        return "Error decrypting password", 500

@app.route("/delete_password/<int:password_id>")
@login_required
def delete_password(password_id):
    entry = PasswordEntry.query.get_or_404(password_id)
    
    # Check if the entry belongs to the current user
    if entry.user_id != session['user_id']:
        flash('You do not have permission to delete this entry.', 'error')
        return redirect(url_for('dashboard'))
    
    db.session.delete(entry)
    db.session.commit()
    flash('Password entry deleted successfully!', 'success')
    return redirect(url_for('dashboard'))

@app.route("/logout")
def logout():
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('intro'))

if __name__ == "__main__":
    app.run(debug=True)