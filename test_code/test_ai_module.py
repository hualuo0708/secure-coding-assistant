from ai.assistant2 import analyze_with_ai


code = """
import sqlite3

username = input("Username: ")

conn = sqlite3.connect("users.db")

query = "SELECT * FROM users WHERE username = '" + username + "'"

cursor = conn.execute(query)

print(cursor.fetchall())
"""


result = analyze_with_ai(code, "Python")


print("\n===== AI SECURITY ANALYSIS =====\n")
print(result)