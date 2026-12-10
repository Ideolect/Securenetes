# A deliberately leaky web app for the sweep test: it serves a .git folder and sends no security headers.
FROM nginx:1.27-alpine
COPY default.conf /etc/nginx/conf.d/default.conf
COPY site /usr/share/nginx/html
RUN mkdir -p /usr/share/nginx/html/.git && \
    printf '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://example.invalid/acme/shop.git\n' > /usr/share/nginx/html/.git/config && \
    printf 'ref: refs/heads/main\n' > /usr/share/nginx/html/.git/HEAD
