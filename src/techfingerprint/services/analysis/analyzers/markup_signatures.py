"""Проверенные источники сигнатур для локальных HTML, CSS и JavaScript."""
from dataclasses import dataclass
import re


from techfingerprint.services.analysis.analyzers.base import SEMVER


@dataclass(frozen=True)
class ScriptSignature:
    name: str
    category: str
    hosts: tuple[str, ...]
    path: str
    query: tuple[str, str] | None = None


# Официальные точки подключения. Пути и параметры подтверждают присутствие
# ссылки, но не успешное выполнение и не версию сервиса. Полная числовая
# версия фиксируется только у Shopify BuyButton.js, когда она явно в пути.
# Лицензии хостинговых скриптов не выводятся из лицензий документации.
SCRIPT_SIGNATURES = (
    # https://docs.stripe.com/sdks/stripejs-versioning · https://github.com/stripe/stripe-js#versioning
    ScriptSignature('Stripe', 'payment', ('js.stripe.com',), r'/(?:v3/?|(?:acacia|basil|clover|dahlia|endive)/stripe\.js)'),
    # https://developer.paypal.com/sdk/js/v5/configuration
    ScriptSignature('PayPal', 'payment', ('www.paypal.com',), r'/sdk/js', ('client-id', r'[A-Za-z0-9_-]+')),
    # https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid
    ScriptSignature('Google Identity Services', 'identity', ('accounts.google.com',), r'/gsi/client'),
    # https://developers.google.com/recaptcha/docs/display
    ScriptSignature('Google reCAPTCHA', 'anti_bot', ('www.google.com',), r'/recaptcha/api\.js'),
    # https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/
    ScriptSignature('Cloudflare Turnstile', 'anti_bot', ('challenges.cloudflare.com', 'challenges.cloudflare-cn.com'),
                    r'/turnstile/v0/api\.js'),
    # https://developers.google.com/tag-platform/devguides/existing
    ScriptSignature('Google Analytics', 'analytics', ('www.googletagmanager.com',), r'/gtag/js', ('id', r'G-[A-Z0-9]+')),
    # https://developers.google.com/tag-platform/tag-manager/datalayer
    ScriptSignature('Google Tag Manager', 'tag_manager', ('www.googletagmanager.com',), r'/gtm\.js', ('id', r'GTM-[A-Z0-9]+')),
    # MIT. Этот браузерный SDK подключает корзину, но не определяет CMS сайта.
    # https://shopify.github.io/buy-button-js/ · https://github.com/Shopify/buy-button-js/blob/main/LICENSE.txt
    ScriptSignature('Shopify BuyButton.js', 'ecommerce', ('sdks.shopifycdn.com',),
                    rf'/buy-button/(?:latest|(?P<version>{SEMVER}))/buybutton\.js'),
    # https://developers.intercom.com/installing-intercom/web/installation
    ScriptSignature('Intercom', 'customer_support', ('widget.intercom.io',), r'/widget/[a-z0-9]+'),
    # https://dev.wix.com/docs/go-headless/self-managed-headless/site-scripts/load-site-scripts-on-a-self-managed-project
    # Скрипт интеграции Wix Headless может находиться на любом домене сайта.
    ScriptSignature('Wix Headless', 'low_code', ('manage.wix.com',),
                    r'/_api/headless-business-setup/v1/headless-business/site-script\.js'),
)


@dataclass(frozen=True)
class BannerSignature:
    name: str
    kinds: tuple[str, ...]
    lines: re.Pattern[str]
    category: str = 'library'


# Заголовки официальных дистрибутивов. Версия относится к компоненту файла.
BANNER_SIGNATURES = (
    # MIT · https://github.com/twbs/bootstrap/blob/v5.3.8/dist/css/bootstrap.css
    # https://github.com/twbs/bootstrap/blob/v5.3.8/dist/js/bootstrap.js
    BannerSignature('Bootstrap', ('css', 'js'), re.compile(rf'Bootstrap +v(?P<version>{SEMVER}) +\(https://getbootstrap\.com/?\)')),
    # MIT для кода, CC BY 4.0 для иконок, OFL 1.1 для шрифтов.
    # https://github.com/FortAwesome/Font-Awesome/blob/6.x/css/all.min.css
    BannerSignature('Font Awesome', ('css',), re.compile(rf'Font Awesome Free (?P<version>{SEMVER}) by @fontawesome - https://fontawesome\.com/?')),
    # MIT · https://github.com/animate-css/animate.css/blob/v4.1.1/animate.css
    BannerSignature('Animate.css', ('css',), re.compile(rf'animate\.css - https://animate\.style/?\nVersion - (?P<version>{SEMVER})')),
    # MIT · https://github.com/jquery/jquery-ui/blob/1.14.1/dist/jquery-ui.min.js
    BannerSignature('jQuery UI', ('js',), re.compile(rf'jQuery UI - v(?P<version>{SEMVER}) - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}\nhttps://jqueryui\.com/?')),
    # MIT · https://github.com/tailwindlabs/tailwindcss/blob/main/LICENSE
    # https://github.com/tailwindlabs/tailwindcss/blob/main/packages/tailwindcss/src/index.ts#L673-L675
    BannerSignature('Tailwind CSS', ('css',),
                    re.compile(rf'tailwindcss v(?P<version>{SEMVER}) \| MIT License \| https://tailwindcss\.com'),
                    'framework'),
    # MIT · https://github.com/medialize/URI.js/blob/gh-pages/CHANGELOG.md
    BannerSignature('URI.js', ('js',),
                    re.compile(rf'URI\.js v(?P<version>{SEMVER}) https?://medialize\.github\.io/URI\.js/')),
    # MIT · https://github.com/desandro/imagesloaded
    BannerSignature('imagesLoaded', ('js',),
                    re.compile(rf'imagesLoaded PACKAGED v(?P<version>{SEMVER})\n'
                               r'JavaScript is all like "[^"\n]{1,100}"\nMIT License')),
    # MIT · https://github.com/zenorocha/clipboard.js
    BannerSignature('Clipboard.js', ('js',),
                    re.compile(rf'clipboard\.js v(?P<version>{SEMVER})\nhttps://clipboardjs\.com/')),
    # MIT · https://github.com/olivernn/lunr.js
    BannerSignature('Lunr.js', ('js',),
                    re.compile(rf'lunr - https?://lunrjs\.com - [^\n]{{1,100}} - (?P<version>{SEMVER})')),
    # MIT · https://github.com/necolas/normalize.css
    BannerSignature('Normalize.css', ('css',),
                    re.compile(rf'normalize\.css v(?P<version>{SEMVER}) \| MIT License \| github\.com/necolas/normalize\.css'),
                    'css_library'),
    # MIT · https://github.com/mailcheck/mailcheck
    BannerSignature('Mailcheck', ('js',),
                    re.compile(r'Mailcheck https://github\.com/Kicksend/mailcheck\n'
                               r'Author\nDerrick Ko \(@derrickko\)\n\nLicense\n'
                               r'Copyright \(c\) [0-9]{4} Receivd, Inc\.\n\n'
                               r'Licensed under the MIT License\.\n\nv (?P<version>[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)')),
    # MIT or GPL-2.0 · https://github.com/carhartl/jquery-cookie
    BannerSignature('jQuery Cookie', ('js',),
                    re.compile(r'jQuery Cookie Plugin v(?P<version>[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)\n'
                               r'https?://github\.com/carhartl/jquery-cookie')),
    # BSD-3-Clause · https://github.com/getsentry/sentry-javascript/blob/develop/docs/changelog/v4.md
    BannerSignature('Raven.js', ('js',),
                    re.compile(rf'Raven\.js (?P<version>{SEMVER}) \([0-9a-f]{{7,12}}\) \| github\.com/getsentry/raven-js'),
                    'error_tracking'),
)
