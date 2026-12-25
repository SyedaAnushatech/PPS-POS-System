import sqlite3

# Agar pos.db instance folder mein ho to "instance/pos.db" likhein
conn = sqlite3.connect("pos.db")
conn.execute("ALTER TABLE user ADD COLUMN email VARCHAR(120)")
conn.commit()
conn.close()
print("Email column add ho gaya!")