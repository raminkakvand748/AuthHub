
# AuthHub

AuthHub is a Django-based authentication and account security project built with Python, Django, and PostgreSQL.

The goal of this project is to develop a secure and extensible authentication system while learning and implementing real-world Django development practices.

## Features

### Authentication
- User registration and login.
- Email verification with expiring verification links.
- Resending verification emails with rate limiting.
- Secure logout functionality.

### Password Management
- Password reset through email.
- Authenticated password changes.
- Password validation using Django's password validators.
- Rate limiting for password reset requests.

### Email Management
- Secure email address changes.
- Pending email address reservations.
- Email ownership verification.
- Cancellation of pending email changes.

### Login Security
- Login attempt tracking.
- Protection against repeated failed login attempts.
- IP-based and username/IP-based rate limiting.
- Generic authentication error messages.
- New-IP login notifications.

### Session and Device Management
- Track authenticated user sessions.
- View active devices and login activity.
- Revoke individual sessions remotely.
- Log out all devices.
- Invalidate sessions after password changes and password resets.

### Additional Features
- User profiles.
- Notifications.
- Teams.
- Django admin integration.
- Expired unverified account cleanup.

## Technology Stack

- Python 3.13
- Django 5.2
- PostgreSQL
- Psycopg
- python-dotenv

## Requirements

Before installing AuthHub, make sure you have:

- Python 3.13 installed.
- PostgreSQL installed and running.
- Git installed.

The project was developed and tested using PostgreSQL 18.

## Installation

### 1. Clone the repository

```powershell
git clone https://github.com/raminkakvand748/AuthHub.git
cd AuthHub
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

Upgrade pip:

```powershell
python -m pip install --upgrade pip
```

Install the project dependencies:

```powershell
pip install -r requirements.txt
```

### 4. Create a PostgreSQL database

Open PostgreSQL using your administrator account:

```powershell
psql -U postgres -h 127.0.0.1 -p 5432
```

Create a dedicated database user:

```sql
CREATE ROLE authhub_user
WITH LOGIN PASSWORD 'choose-a-strong-password';
```

Create the database:

```sql
CREATE DATABASE authhub OWNER authhub_user;
```

For running Django's test suite, grant the local development database user permission to create test databases:

```sql
ALTER ROLE authhub_user CREATEDB;
```

This permission is intended for local development and testing. A production database account should use more restricted permissions.

Exit PostgreSQL:

```sql
\q
```

### 5. Configure environment variables

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Generate a new Django secret key:

```powershell
python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
```

Open `.env`:

```powershell
notepad .env
```

Configure it using your own credentials:

```env
DJANGO_SECRET_KEY=your-generated-secret-key

DB_NAME=authhub
DB_USER=authhub_user
DB_PASSWORD=your-postgresql-password
DB_HOST=127.0.0.1
DB_PORT=5432
```

Never commit your real `.env` file or share its contents.

### 6. Apply database migrations

```powershell
python manage.py migrate
```

Django will create the application's database tables.

### 7. Create an administrator account

```powershell
python manage.py createsuperuser
```

Follow the prompts to create your own administrator account.

Every developer maintains their own accounts and database. No existing AuthHub administrator account is required.

### 8. Run the development server

```powershell
python manage.py runserver
```

Open:

- Homepage: http://127.0.0.1:8000/
- Login: http://127.0.0.1:8000/login/
- Registration: http://127.0.0.1:8000/register/
- Dashboard: http://127.0.0.1:8000/dashboard/
- Django Admin: http://127.0.0.1:8000/admin/

## Running Tests

Run the complete accounts test suite:

```powershell
python manage.py test accounts -v 2
```

Check the Django configuration:

```powershell
python manage.py check
```

Check for missing migrations:

```powershell
python manage.py makemigrations --check --dry-run
```

The project currently has 124 passing automated tests.

## Email Configuration

During development, AuthHub uses Django's console email backend.

Emails are printed in the terminal instead of being delivered to real email addresses.

A real email provider will need to be configured before production deployment.

## Security and Production Status

AuthHub is currently under development.

Its existing security features include login rate limiting, email verification, password recovery, login activity tracking, and session revocation.

The current settings are intended for local development, not direct production deployment.

Before deploying, the project requires additional production hardening, including:

- Secure production environment configuration.
- HTTPS and secure cookie settings.
- Production email delivery.
- Shared caching.
- Production logging and error handling.
- Deployment-specific security configuration.

## Project Repository

GitHub:

https://github.com/raminkakvand748/AuthHub

## License

No license has been added yet.
