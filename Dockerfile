FROM php:8.2-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        libzip-dev \
        unzip \
    && docker-php-ext-install pdo_mysql \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*

# Configure Apache DocumentRoot & AllowOverride All for .htaccess security rules
RUN sed -i 's/AllowOverride None/AllowOverride All/g' /etc/apache2/apache2.conf

WORKDIR /var/www/html
COPY . /var/www/html

RUN mkdir -p /var/www/html/assets/uploads/avatars \
             /var/www/html/assets/uploads/materials \
             /var/www/html/storage/logs \
    && chown -R www-data:www-data /var/www/html/assets/uploads /var/www/html/storage \
    && chmod +x /var/www/html/docker/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["/var/www/html/docker/entrypoint.sh"]
