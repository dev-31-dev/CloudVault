import os
import shutil
import secrets
import json
import re
import hashlib
import time
from datetime import datetime, timezone, timedelta
from flask import render_template, request, redirect, url_for, session, flash, send_file, make_response, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from config import app, ADMIN_USER, ADMIN_PASSWORD, cache_dir, users_dir, supabase, s3_client, B2_BUCKET_NAME, app_dir
from app.models import *
from app.services import *
from Crypto.Random import get_random_bytes


def is_admin():
    return session.get("username") == ADMIN_USER

@app.route("/admin/panel",methods=['GET'])
def admin_panel():
    if not is_admin():
        return redirect(url_for("login_user"))
    users = load_users()
    active_user = session.get("username", None)
    bucket_usage = get_bucket_usage()
    storage_usage = get_all_users_storage_usage(users)
    egress_usage = get_egress_usage() if s3_client else None
    return render_template("admin_panel.html", users=users, active_user=active_user,
                           bucket_usage=bucket_usage, storage_usage=storage_usage,
                           egress_usage=egress_usage)

@app.route("/admin/shutdown",methods=['POST'])
def admin_shutdown():
    if not is_admin():
        return redirect(url_for('login_user'))
    shutdown_func=request.environ.get("werkzeug.server.shutdown")
    if shutdown_func is None:
        return "Server not running with Werkzeug (can't shut down this way)."
    shutdown_func()
    return "Server is shutting down"

@app.route("/admin/force_shutdown", methods=["POST"])
def admin_force_shutdown():
    if not is_admin():
        return redirect(url_for("login_user"))
    os._exit(0)

@app.route("/admin/remove_user", methods=["POST"])
def admin_remove_user():
    if not is_admin():
        return redirect(url_for("login_user"))
    username = request.form.get("username")
    user_folder = os.path.join(users_dir, username)
    users = load_users()
    if username in users:
        users.pop(username)
        save_users(users)
        db_delete_user(username)
        if supabase is not None:
            try:
                supabase.table('users').delete().eq('username', username).execute()
            except Exception as e:
                print(f"Failed to delete from Supabase: {e}")
                
        if os.path.exists(user_folder):
            shutil.rmtree(user_folder)
    return redirect(url_for("admin_panel"))

@app.route("/admin/sync_b2", methods=["POST"])
def admin_sync_b2():
    if not is_admin():
        return redirect(url_for("login_user"))
    result = sync_local_to_b2()
    # Show result as a simple page
    return (
        f"<h2>Sync Complete</h2>"
        f"<p>Uploaded: {result.get('uploaded', 0)}</p>"
        f"<p>Already in bucket: {result.get('skipped', 0)}</p>"
        f"<p>Errors: {result.get('errors', 0)}</p>"
        f"<a href='/admin/panel'>Back to Admin Panel</a>"
    )

@app.route('/register', methods=['GET','POST'])
def register_user():
    if request.method=='POST':
        users=load_users()
        username=request.form.get("username")
        password=request.form.get("password")
        if username==ADMIN_USER:
            return render_template("register.html",error="This username is reserved")
        if username in users:
            return render_template("register.html",error="Username already exists")
            
        hashed_pw = generate_password_hash(password)
        users[username]={"password": hashed_pw}
        save_users(users)
        ensure_user_e2ee_keys(username, password)
                
        user_folder=os.path.join(users_dir,username)
        os.makedirs(os.path.join(user_folder,"encrypted"), exist_ok=True)
        os.makedirs(os.path.join(user_folder,"decrypted"), exist_ok=True)
        return redirect(url_for("login_user"))
    return render_template('register.html')

@app.route('/',methods=['GET','POST'])
@app.route('/login',methods=['GET','POST'])
def login_user():
    if request.method in ('GET', 'HEAD'):
        return render_template('login.html')
    if request.method=='POST':
        users=load_users()
        username = request.form.get("username")
        password = request.form.get("password")
        if username==ADMIN_USER and password==ADMIN_PASSWORD:
            session.clear()
            session['username']=ADMIN_USER
            return redirect(url_for('admin_panel'))
        if username in users and check_password_hash(users[username]["password"],password):
            session['username']=username
            session['password']=password
            key=derive_key(username,password)
            user_folder=os.path.join(users_dir,username)
            enc_dir=os.path.join(user_folder,"encrypted")
            dec_dir=os.path.join(user_folder,"decrypted")
            os.makedirs(enc_dir,exist_ok=True)
            os.makedirs(dec_dir,exist_ok=True)
            verify_and_cleanup_on_login(username, key, users_dir)
            ensure_user_e2ee_keys(username, password)
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html',error="Invalid username or password")
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'username' in session:
        username=session['username']
        
        if username == ADMIN_USER:
            session.clear()
            return redirect(url_for('login_user'))
        
        user_folder = os.path.join(users_dir, username)
        dec_dir = os.path.join(user_folder, "decrypted")
        
        if os.path.exists(dec_dir):
            for root, dirs, files in os.walk(dec_dir, topdown=False):
                for file in files:
                    try:
                        os.remove(os.path.join(root, file))
                    except:
                        pass
                for dir in dirs:
                    try:
                        os.rmdir(os.path.join(root, dir))
                    except:
                        pass
        
        session.clear()
    return redirect(url_for('login_user'))

