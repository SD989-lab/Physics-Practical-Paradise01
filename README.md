# Physics Practical Paradise

This is a Flask web app that uses PostgreSQL for student accounts, sessions, and practical bookings. Python 3.10 or newer is recommended.

## Database setup

Set `DATABASE_URL` to a PostgreSQL connection URL before starting the app. The app does not create or fall back to a local SQLite database. Database migrations are in `migrations/` and are recorded in the PostgreSQL `schema_migrations` table.

Install the Python packages:

```powershell
python -m pip install -r requirements.txt
```

For local development, set the URL for a PostgreSQL database you can reach, then initialize the schema and run the Flask development server:

```powershell
$env:DATABASE_URL = "postgresql://USER:PASSWORD@HOST:5432/DATABASE"
python -c "from server import initialize_db; initialize_db()"
python server.py
```

Open `http://127.0.0.1:8003` in a browser. Do not put a real database URL or password in source control.

The PostgreSQL migration creates tables for students, login sessions, practical activities, and sequential user IDs. New IDs begin at `3PGM 0079`. The migration creates the schema; it does not copy rows from the previous local SQLite database. If those records need to be retained, migrate them separately and only to an approved database.

## Deploy with Render

1. Push this project to a private Git repository. `.gitignore` excludes the local SQLite directory, `.env` files, and Python cache files.
2. Create a PostgreSQL database and a Web Service in the same Render region.
3. Set `DATABASE_URL` on the Web Service to the database's internal connection URL, and set `PHYSICS_LAB_SECURE_COOKIES=1`.
4. Set the build command to `pip install -r requirements.txt`.
5. Set the start command to:

   ```text
   python -c "from server import initialize_db; initialize_db()" && gunicorn server:app --bind 0.0.0.0:$PORT
   ```

The first command applies pending migrations. Gunicorn runs the Flask app and binds to Render's public-service port.

This project collects student names, schools, email addresses, and phone numbers. Before collecting real student data, use a school-approved hosting service over HTTPS and follow the school's privacy and consent requirements. Keep database credentials private, restrict database access, and enable backups.
