# PHP tooling on top of the base.
FROM arena-base:latest
RUN apt-get update && apt-get install -y --no-install-recommends \
      php-cli php-xml php-mbstring php-zip php-curl php-sqlite3 php-intl php-gd php-ldap php-bcmath composer \
    && rm -rf /var/lib/apt/lists/*
