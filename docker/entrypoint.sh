#!/usr/bin/env bash
set -euo pipefail

# Support Railway / Render dynamic PORT
PORT="${PORT:-80}"
sed -i "s/Listen 80/Listen ${PORT}/g" /etc/apache2/ports.conf
sed -i "s/<VirtualHost \*:80>/<VirtualHost *:${PORT}>/g" /etc/apache2/sites-available/000-default.conf

# Support Railway built-in MYSQL* variables seamlessly if DB_* are not explicitly set
export DB_HOST="${DB_HOST:-${MYSQLHOST:-127.0.0.1}}"
export DB_PORT="${DB_PORT:-${MYSQLPORT:-3306}}"
export DB_NAME="${DB_NAME:-${MYSQLDATABASE:-scms_db}}"
export DB_USER="${DB_USER:-${MYSQLUSER:-root}}"
export DB_PASS="${DB_PASS:-${MYSQLPASSWORD:-}}"

mkdir -p /var/www/html/assets/uploads/avatars /var/www/html/assets/uploads/materials /var/www/html/storage/logs
chown -R www-data:www-data /var/www/html/assets/uploads /var/www/html/storage

# Wait briefly for MySQL and run idempotent schema + seed initializer
if [ -n "${DB_HOST}" ]; then
    for i in $(seq 1 15); do
        if php /var/www/html/database/init.php; then
            break
        fi
        echo "Waiting for MySQL at ${DB_HOST}:${DB_PORT} (attempt ${i}/15)..."
        sleep 2
    done
fi

exec apache2-foreground
