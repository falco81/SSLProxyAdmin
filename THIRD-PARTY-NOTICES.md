# Third-party components

The code of this project is under the [MIT license](LICENSE.md). The parts below come from other projects and keep their own licenses.

| Component | Used in | License |
|---|---|---|
| [Preact](https://github.com/preactjs/preact) | `sslproxyadmin/static/vendor/preact-htm.js` | MIT, [text](sslproxyadmin/static/vendor/preact-LICENSE.txt) |
| [htm](https://github.com/developit/htm) | `sslproxyadmin/static/vendor/preact-htm.js` | Apache 2.0, [text](sslproxyadmin/static/vendor/htm-LICENSE.txt) |
| [Lucide](https://github.com/lucide-icons/lucide) icons | `sslproxyadmin/static/js/icons.js` | ISC, [text](sslproxyadmin/static/vendor/lucide-LICENSE.txt) |
| Bricolage Grotesque, Hanken Grotesk, Spline Sans Mono | `sslproxyadmin/static/vendor/*.woff2` | SIL OFL 1.1, [text](sslproxyadmin/static/vendor/fonts-OFL.txt) |
| [nginx documentation](https://nginx.org/en/docs/), syntax and first sentences about directives | `sslproxyadmin/static/data/directives.json` | BSD 2-clause, [text](sslproxyadmin/static/data/nginx-docs-LICENSE.txt) |
| [Natural Earth](https://www.naturalearthdata.com/) | `sslproxyadmin/static/js/world.js` | public domain |

The installer downloads these parts to the server, they are not in the repository: nginx, ModSecurity, ModSecurity-nginx, ngx_http_geoip2_module, OWASP CRS,
geoipupdate, and a database of countries: GeoLite2 by MaxMind or DB-IP Lite ([db-ip.com](https://db-ip.com), CC BY 4.0).
Lists of addresses and rules (Spamhaus, Emerging Threats, FireHOL and others) are downloaded only when they are switched on and have their own terms.
