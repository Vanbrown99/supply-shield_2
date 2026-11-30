"""Typosquatting / dependency-confusion heuristics.

A package is suspicious when its name is *close to but different from* a very popular
package of the same ecosystem: small edit distance, character swaps, homoglyphs,
separator tricks, or well-known prefixes/suffixes added to a popular name.
"""

from __future__ import annotations

import re

POPULAR: dict[str, list[str]] = {
    "npm": """react react-dom lodash express axios chalk commander debug moment request vue
        webpack typescript jquery underscore async bluebird uuid yargs minimist glob mkdirp rimraf
        semver dotenv cors body-parser mongoose redux classnames prop-types inquirer colors
        jsonwebtoken bcrypt socket.io nodemon eslint prettier jest mocha chai babel-core
        core-js rxjs tslib zone.js next nuxt angular svelte electron puppeteer cheerio
        node-fetch cross-env ws fs-extra through2 qs mime ms bn.js aws-sdk winston morgan
        passport sequelize pg mysql mysql2 redis knex graphql apollo-server dayjs date-fns
        handlebars ejs pug marked highlight.js d3 three chart.js vite rollup esbuild
        tailwindcss postcss autoprefixer sass less styled-components immer zustand
        event-stream coffee-script nodemailer sharp multer helmet ua-parser-js
        coa rc eslint-scope electron-builder discord.js""".split(),
    "PyPI": """requests numpy pandas django flask urllib3 setuptools six python-dateutil pyyaml
        boto3 botocore certifi idna charset-normalizer typing-extensions pip wheel attrs
        cryptography jinja2 markupsafe click packaging pytest scipy matplotlib pillow
        sqlalchemy psycopg2 pymongo redis celery fastapi uvicorn pydantic starlette httpx
        aiohttp tornado beautifulsoup4 lxml scrapy selenium tensorflow torch keras
        scikit-learn opencv-python transformers tqdm colorama rich jsonschema pyjwt
        paramiko fabric ansible docker kubernetes protobuf grpcio werkzeug gunicorn
        openpyxl xlrd pytz tzdata simplejson ujson orjson pycryptodome bcrypt passlib
        pyopenssl rsa oauthlib google-auth openai langchain huggingface-hub
        python-dotenv toml tomli virtualenv poetry black flake8 mypy isort pylint
        coverage tox nose mock faker arrow pendulum networkx sympy seaborn plotly
        dash streamlit gradio jupyter ipython notebook""".split(),
    "Maven": """org.springframework:spring-core org.springframework:spring-web
        org.springframework.boot:spring-boot-starter org.springframework.boot:spring-boot-starter-web
        com.fasterxml.jackson.core:jackson-databind com.fasterxml.jackson.core:jackson-core
        org.apache.logging.log4j:log4j-core org.apache.logging.log4j:log4j-api log4j:log4j
        org.slf4j:slf4j-api ch.qos.logback:logback-classic com.google.guava:guava
        org.apache.commons:commons-lang3 commons-io:commons-io commons-collections:commons-collections
        org.apache.commons:commons-text junit:junit org.junit.jupiter:junit-jupiter
        org.mockito:mockito-core org.hibernate:hibernate-core com.google.code.gson:gson
        org.apache.httpcomponents:httpclient com.squareup.okhttp3:okhttp org.yaml:snakeyaml
        org.projectlombok:lombok mysql:mysql-connector-java org.postgresql:postgresql
        io.netty:netty-all org.apache.tomcat.embed:tomcat-embed-core
        com.thoughtworks.xstream:xstream org.bouncycastle:bcprov-jdk15on""".split(),
    "Go": """github.com/gin-gonic/gin github.com/gorilla/mux github.com/sirupsen/logrus
        github.com/spf13/cobra github.com/spf13/viper github.com/stretchr/testify
        github.com/go-sql-driver/mysql github.com/lib/pq github.com/golang/protobuf
        google.golang.org/grpc google.golang.org/protobuf github.com/google/uuid
        github.com/pkg/errors go.uber.org/zap github.com/gorilla/websocket
        github.com/labstack/echo github.com/go-redis/redis github.com/redis/go-redis
        github.com/jackc/pgx github.com/golang-jwt/jwt github.com/dgrijalva/jwt-go
        gopkg.in/yaml.v2 gopkg.in/yaml.v3 golang.org/x/crypto golang.org/x/net
        golang.org/x/sys golang.org/x/text github.com/aws/aws-sdk-go
        github.com/prometheus/client_golang github.com/boltdb/bolt
        github.com/gofiber/fiber github.com/urfave/cli github.com/hashicorp/consul""".split(),
    "crates.io": """serde serde_json serde_derive tokio rand clap syn quote proc-macro2 log regex
        lazy_static anyhow thiserror futures reqwest hyper chrono libc bitflags itertools once_cell base64
        bytes tracing env_logger num-traits cfg-if memchr smallvec uuid url hex sha2 rayon parking_lot
        crossbeam time toml tempfile walkdir axum actix-web diesel sqlx openssl ring rustls""".split(),
    "Packagist": """laravel/framework symfony/console symfony/http-foundation symfony/http-kernel
        symfony/routing symfony/yaml guzzlehttp/guzzle monolog/monolog phpunit/phpunit doctrine/orm
        doctrine/dbal twig/twig league/flysystem nesbot/carbon vlucas/phpdotenv psr/log
        psr/http-message ramsey/uuid composer/composer phpstan/phpstan mockery/mockery fakerphp/faker
        laravel/sanctum predis/predis firebase/php-jwt aws/aws-sdk-php""".split(),
    "RubyGems": """rails rake rack bundler nokogiri json activesupport activerecord actionpack puma
        rspec rspec-core devise sidekiq redis mysql2 sinatra thor i18n tzinfo concurrent-ruby
        minitest rubocop faraday httparty bcrypt aws-sdk-core capybara sprockets sass-rails
        turbo-rails pry byebug racc rexml rdoc ffi psych mail mime-types mini_portile2 nio4r loofah
        builder erubi zeitwerk websocket-driver rails-dom-testing""".split(),
    "NuGet": """Newtonsoft.Json Serilog NLog log4net AutoMapper Dapper EntityFramework
        Microsoft.EntityFrameworkCore Microsoft.Extensions.Logging Microsoft.Extensions.DependencyInjection
        Polly xunit NUnit Moq FluentAssertions FluentValidation MediatR Swashbuckle.AspNetCore
        System.Text.Json RestSharp StackExchange.Redis Npgsql MySql.Data Microsoft.Data.SqlClient
        System.Data.SqlClient BouncyCastle Portable.BouncyCastle Castle.Core Humanizer CsvHelper
        Hangfire""".split(),
}

_POPULAR_SETS = {eco: {n.lower(): n for n in names} for eco, names in POPULAR.items()}  # lower -> display
# Registries that treat "-" and "_" as the same name: such variants are the same package, not a squat.
_SEPARATOR_INSENSITIVE = {"crates.io", "PyPI"}

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "i": "l"})
# Language-marker affixes typical of squats ("python-requests", "lodash-js"). Generic suffixes such
# as "-core" or "-cli" are left out: they mostly denote legitimate companion packages (pydantic-core).
AFFIXES = ("python-", "py-", "py", "node-", "js-", "-js", ".js", "-py", "-python", "-node", "2", "3")


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (transpositions count as one edit)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _comparable(name: str, ecosystem: str) -> str:
    name = name.lower()
    if ecosystem == "Maven":
        name = name.split(":", 1)[-1]
    elif ecosystem == "Go":
        name = name.rstrip("/").rsplit("/", 1)[-1] if name.count("/") >= 2 else name
    elif ecosystem == "npm" and name.startswith("@"):
        name = name.split("/", 1)[-1]
    return name


def _squash(name: str) -> str:
    return re.sub(r"[-_.]", "", name).translate(HOMOGLYPHS)


def check(name: str, ecosystem: str) -> dict | None:
    """Return {"target", "technique", "similarity"} if `name` looks like a typosquat."""
    popular = _POPULAR_SETS.get(ecosystem)
    if not popular or name.lower() in popular:
        return None
    if ecosystem == "npm" and name.startswith("@"):
        return None  # scoped packages are namespaced by their owner
    cand = _comparable(name, ecosystem)
    best: dict | None = None
    for target in popular:
        tcomp = _comparable(target, ecosystem)
        if ecosystem in _SEPARATOR_INSENSITIVE and re.sub(r"[-_]", "", cand) == re.sub(r"[-_]", "", tcomp):
            continue
        if ecosystem in ("Go", "Packagist") and target.rsplit("/", 1)[0] == name.lower().rsplit("/", 1)[0]:
            continue  # same owner/org/vendor: not a squat
        if ecosystem == "Maven" and target.split(":")[0] == name.split(":")[0]:
            continue
        technique, sim = None, 0.0
        if cand == tcomp:
            # Same artifact/repo name published under another group/owner (Maven, Go).
            technique, sim = "namespace", 0.75
        elif _squash(cand) == _squash(tcomp):
            technique, sim = "homoglyph", 0.95
        elif len(tcomp) >= 4:
            dist = damerau_levenshtein(cand, tcomp)
            limit = 1 if len(tcomp) < 7 else 2
            if 0 < dist <= limit:
                technique, sim = "edit_distance", round(1 - dist / max(len(tcomp), len(cand)), 2)
            else:
                for affix in AFFIXES:
                    if cand in (affix + tcomp, tcomp + affix) and cand not in popular:
                        technique, sim = "affix", 0.65
                        break
        if technique and (best is None or sim > best["similarity"]):
            best = {"target": popular[target], "technique": technique, "similarity": sim}
    return best
