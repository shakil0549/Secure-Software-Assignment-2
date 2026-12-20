FROM php:8.2-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev \
    && docker-php-ext-install pdo pdo_pgsql pgsql \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Make the shared "src" folder (DB + auth helpers) importable from the
# public webroot without exposing it to the web server directly.
RUN echo "include_path = .:/var/www/src" > /usr/local/etc/php/conf.d/include-path.ini

WORKDIR /var/www/html
