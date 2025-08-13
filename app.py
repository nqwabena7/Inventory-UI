from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime
import pyodbc
import os

app = Flask(__name__)
app.secret_key = 'your_strong_secret_key'

# ========== Flask-Mail Config ==========
app.config['MAIL_SERVER'] = 'smtp.example.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'your_email@example.com'
app.config['MAIL_PASSWORD'] = 'your_email_password'
mail = Mail(app)

# ========== Database Connection ==========
def get_db_connection():
    return pyodbc.connect(
        'DRIVER={ODBC Driver 17 for SQL Server};'
        'SERVER=localhost\\SQLEXPRESS;'
        'DATABASE=SASDB;'
        'Trusted_Connection=yes;'
    )

# ========== Decorators ==========
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user' not in session:
            flash("Please log in to continue.", 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if 'role' not in session or session['role'] not in roles:
                flash("Access denied.", 'danger')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return wrapper
    return decorator

# ========== Email Helper ==========
def send_alert_email(recipient, subject, body):
    try:
        msg = Message(subject, recipients=[recipient])
        msg.body = body
        mail.send(msg)
    except Exception as e:
        print(f"[Email Error] Could not send to {recipient}: {e}")

# ========== Routes ==========

@app.route('/')
@login_required
def index():
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM Users WHERE Username = ?", (username,))
        user = cursor.fetchone()

        if user and check_password_hash(user.PasswordHash, password):
            session['user'] = user.Username
            session['username'] = user.Username
            session['role'] = user.Role
            flash('Login successful.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT Category, COUNT(*) FROM InventoryItems GROUP BY Category")
    categories = cursor.fetchall()

    colors = ['#007bff', '#28a745', '#ffc107', '#dc3545', '#6f42c1', '#20c997', '#fd7e14', '#6610f2']
    category_summary = [
        {'name': cat[0], 'count': cat[1], 'color': colors[i % len(colors)]}
        for i, cat in enumerate(categories)
    ]

    return render_template("index.html", category_summary=category_summary)

@app.route('/category/<category>')
@role_required('admin', 'staff')
def category_dashboard(category):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT ItemID, Name, Quantity, Category, LastUpdated 
        FROM InventoryItems 
        WHERE Category = ?
    """, category)
    items = cursor.fetchall()
    return render_template("category_dashboard.html", category=category, items=items)

@app.route('/add', methods=['GET', 'POST'])
@login_required
def add_item():
    if session['role'] not in ['admin', 'staff']:
        flash("Unauthorized access.", 'danger')
        return redirect(url_for('index'))

    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        name = request.form['name']
        quantity = request.form['quantity']
        category = request.form['category']
        cursor.execute(
            "INSERT INTO InventoryItems (Name, Quantity, Category, LastUpdated) VALUES (?, ?, ?, ?)",
            (name, quantity, category, datetime.now())
        )
        conn.commit()
        flash("Item added successfully.", 'success')
        return redirect(url_for('index'))

    cursor.execute("SELECT DISTINCT Category FROM InventoryItems")
    categories = [row[0] for row in cursor.fetchall()]
    return render_template('add_item.html', categories=categories)

@app.route('/edit/<int:item_id>', methods=['GET', 'POST'])
@login_required
def edit_item(item_id):
    if session['role'] not in ['admin', 'staff']:
        flash("Unauthorized access.", 'danger')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    cursor = conn.cursor()
    if request.method == 'POST':
        name = request.form['name']
        quantity = request.form['quantity']
        category = request.form['category']
        cursor.execute("""
            UPDATE InventoryItems
            SET Name = ?, Quantity = ?, Category = ?, LastUpdated = ?
            WHERE ItemID = ?
        """, (name, quantity, category, datetime.now(), item_id))
        conn.commit()
        flash("Item updated successfully.", 'success')
        return redirect(url_for('dashboard'))

    cursor.execute("SELECT * FROM InventoryItems WHERE ItemID = ?", (item_id,))
    item = cursor.fetchone()
    return render_template('edit_item.html', item=item)

@app.route('/delete/<int:item_id>')
@login_required
def delete_item(item_id):
    if session['role'] != 'admin':
        flash("Only admin can delete items.", 'danger')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM InventoryItems WHERE ItemID = ?", (item_id,))
    conn.commit()
    flash("Item deleted successfully.", 'info')
    return redirect(url_for('dashboard'))

@app.route('/my_profile')
@login_required
def my_profile():
    return render_template('my_profile.html', username=session['username'], role=session['role'])

@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        old_password = request.form['old_password']
        new_password = request.form['new_password']
        confirm = request.form['confirm_password']

        if new_password != confirm:
            flash("New passwords do not match.", 'danger')
            return redirect(url_for('change_password'))

        cursor.execute("SELECT PasswordHash FROM Users WHERE Username = ?", (session['username'],))
        user = cursor.fetchone()

        if not user or not check_password_hash(user.PasswordHash, old_password):
            flash("Old password is incorrect.", 'danger')
            return redirect(url_for('change_password'))

        new_hash = generate_password_hash(new_password)
        cursor.execute("UPDATE Users SET PasswordHash = ? WHERE Username = ?", (new_hash, session['username']))
        conn.commit()
        flash("Password updated successfully.", 'success')
        return redirect(url_for('dashboard'))

    return render_template('change_password.html')

@app.route('/register', methods=['GET', 'POST'])
@login_required
def register():
    if session['role'] != 'admin':
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = request.form['role']
        hashed_password = generate_password_hash(password)

        cursor.execute("INSERT INTO Users (Username, PasswordHash, Role) VALUES (?, ?, ?)",
                       (username, hashed_password, role))
        conn.commit()
        flash('User registered successfully.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('register.html')

@app.route('/manage_users', methods=['GET', 'POST'])
@login_required
def manage_users():
    if session.get('role') != 'admin':
        flash("Admin access only.", 'danger')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        action = request.form.get('action')
        user_id = int(request.form.get('user_id'))

        if action == 'delete':
            cursor.execute("SELECT Username FROM Users WHERE UserID = ?", (user_id,))
            user_to_delete = cursor.fetchone()
            if user_to_delete and user_to_delete.Username == session['username']:
                flash("You cannot delete your own account.", 'danger')
            else:
                cursor.execute("DELETE FROM Users WHERE UserID = ?", (user_id,))
                flash("User deleted successfully.", 'info')

        elif action == 'promote':
            cursor.execute("UPDATE Users SET Role = 'admin' WHERE UserID = ?", (user_id,))
            flash("User promoted to admin.", 'success')

        elif action == 'demote':
            cursor.execute("UPDATE Users SET Role = 'viewer' WHERE UserID = ?", (user_id,))
            flash("User demoted to viewer.", 'warning')

        conn.commit()

    cursor.execute("SELECT UserID, Username, Role FROM Users")
    users = cursor.fetchall()
    return render_template('manage_users.html', users=users)

@app.route('/place-order', methods=['GET', 'POST'])
@login_required
def place_order():
    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        username = session.get('username')
        product = request.form.get('product')
        quantity = request.form.get('quantity')

        cursor.execute("INSERT INTO Orders (Username, ProductName, Quantity) VALUES (?, ?, ?)",
                       (username, product, quantity))
        conn.commit()
        flash("Order placed successfully!", "success")
        return redirect(url_for('view_orders'))

    cursor.execute("SELECT Name FROM InventoryItems")
    products = [row[0] for row in cursor.fetchall()]
    return render_template('place_order.html', products=products)

@app.route('/my-orders')
@login_required
def view_orders():
    conn = get_db_connection()
    cursor = conn.cursor()
    username = session.get('username')
    cursor.execute("SELECT OrderID, ProductName, Quantity, OrderDate, Status FROM Orders WHERE Username = ?", (username,))
    orders = cursor.fetchall()
    return render_template('view_orders.html', orders=orders)

@app.route('/update-order/<int:order_id>/<string:action>')
@role_required('admin')
def update_order_status_v2(order_id, action):
    conn = get_db_connection()
    cursor = conn.cursor()
    new_status = 'Approved' if action == 'approve' else 'Rejected'

    cursor.execute("SELECT Username FROM Orders WHERE OrderID = ?", (order_id,))
    user_row = cursor.fetchone()
    if user_row:
        username = user_row[0]
        cursor.execute("SELECT Email FROM Users WHERE Username = ?", (username,))
        email_row = cursor.fetchone()
        if email_row:
            email = email_row[0]
            send_alert_email(email, f"Order {new_status}", f"Your order #{order_id} has been {new_status.lower()}.")

    cursor.execute("UPDATE Orders SET Status = ? WHERE OrderID = ?", (new_status, order_id))
    conn.commit()
    flash(f"Order {new_status}.", 'info')
    return redirect(url_for('all_orders'))

@app.route('/admin/orders', methods=['GET', 'POST'])
@role_required('admin')
def all_orders():
    conn = get_db_connection()
    cursor = conn.cursor()

    status_filter = request.form.get('status') if request.method == 'POST' else ''
    user_filter = request.form.get('username') if request.method == 'POST' else ''

    query = "SELECT OrderID, Username, ProductName, Quantity, OrderDate, Status FROM Orders WHERE 1=1"
    params = []

    if status_filter:
        query += " AND Status = ?"
        params.append(status_filter)

    if user_filter:
        query += " AND Username = ?"
        params.append(user_filter)

    cursor.execute("SELECT DISTINCT Username FROM Orders")
    all_users = [row[0] for row in cursor.fetchall()]

    cursor.execute(query, params)
    orders = cursor.fetchall()

    return render_template("admin_orders.html", orders=orders, all_users=all_users, selected_status=status_filter, selected_user=user_filter)

@app.route('/manage_orders')
@app.route('/manage_orders/<status>')
@login_required
@role_required(['admin', 'staff'])
def manage_orders(status=None):
    cursor = conn.cursor()

    # Count summary stats
    cursor.execute("SELECT COUNT(*) FROM Orders")
    total_orders = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM Orders WHERE status='pending'")
    pending_orders = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM Orders WHERE status='approved'")
    approved_orders = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM Orders WHERE status='rejected'")
    rejected_orders = cursor.fetchone()[0]

    # Fetch orders based on filter
    if status in ['pending', 'approved', 'rejected']:
        cursor.execute("SELECT * FROM Orders WHERE status=?", status)
        filter_status = status
    else:
        cursor.execute("SELECT * FROM Orders")
        filter_status = None

    rows = cursor.fetchall()
    orders = []
    for row in rows:
        orders.append({
            'id': row.id,
            'product_name': row.product_name,
            'quantity': row.quantity,
            'ordered_by': row.ordered_by,
            'status': row.status,
            'date_ordered': row.date_ordered
        })

    return render_template('manage_orders.html',
                           orders=orders,
                           total_orders=total_orders,
                           pending_orders=pending_orders,
                           approved_orders=approved_orders,
                           rejected_orders=rejected_orders,
                           filter_status=filter_status)

@app.route('/update_order_status/<int:order_id>/<action>')
@login_required
@role_required('admin', 'staff')
def update_order_status(order_id, action):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT ProductName, Quantity, Status FROM Orders WHERE OrderID = ?", (order_id,))
    order = cursor.fetchone()
    if not order:
        flash("Order not found.", "danger")
        return redirect(url_for('manage_orders'))

    product_name, quantity, current_status = order
    quantity = int(quantity)

    if current_status != 'pending':
        flash("Only pending orders can be updated.", "warning")
        return redirect(url_for('manage_orders'))

    if action == 'approve':
        # Check and update inventory
        cursor.execute("SELECT Quantity FROM InventoryItems WHERE Name = ?", (product_name,))
        stock = cursor.fetchone()
        if not stock or stock[0] < quantity:
            flash("Insufficient inventory to approve this order.", "danger")
            return redirect(url_for('manage_orders'))

        new_qty = stock[0] - quantity
        cursor.execute("UPDATE InventoryItems SET Quantity = ? WHERE Name = ?", (new_qty, product_name))
        new_status = 'approved'

    elif action == 'reject':
        new_status = 'rejected'
    else:
        flash("Invalid action", "danger")
        return redirect(url_for('manage_orders'))

    cursor.execute("UPDATE Orders SET Status = ? WHERE OrderID = ?", (new_status, order_id))
    conn.commit()
    flash(f"Order #{order_id} {new_status}.", "success")
    return redirect(url_for('manage_orders'))

@app.route('/order-dashboard')
@login_required
@role_required('admin', 'staff')
def order_dashboard():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT TOP 5 ProductName, SUM(Quantity) as TotalOrdered
        FROM Orders
        WHERE Status = 'approved'
        GROUP BY ProductName
        ORDER BY TotalOrdered DESC
    """)
    top_products = cursor.fetchall()

    return render_template('order_dashboard.html', top_products=top_products)



# ========== Run ==========
if __name__ == '__main__':
    app.run(debug=True)
