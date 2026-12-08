FROM nginx:1.29-alpine
RUN apk add --no-cache openssl
COPY client/ /usr/share/nginx/html/
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY deploy/web-entrypoint.sh /usr/local/bin/web-entrypoint
RUN chmod 755 /usr/local/bin/web-entrypoint
EXPOSE 80 443
ENTRYPOINT ["/usr/local/bin/web-entrypoint"]
