<?php
// Configuration for the Mobile Claude AI API.
// Copy to config.php OUTSIDE your web root (or deny it in your web server),
// and include it from api.php. Never commit the real file.

// --- database socket (or leave undefined for the default) ---
define('WL_DB_SOCKET', '/run/mysqld/mysqld.sock');

// --- secrets delivery ---
// 32-byte hex key used to encrypt secret values at rest in the `secrets` table.
//   php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
define('MCA_SECRETS_KEY', '');

// --- push notifications (optional) ---
// Any endpoint that accepts a POST body as the message. ntfy.sh works with no
// account: pick an unguessable topic and subscribe to it on your phone.
//   define('MCA_PUSH_URL', 'https://ntfy.sh/your-unguessable-topic');
define('MCA_PUSH_URL', '');

// --- signed self-update (optional) ---
// Directory holding the canonical copies of disk/.mca/vault/*, and the
// libsodium Ed25519 secret key (64-byte hex) used to sign the manifest.
// Generate a keypair:
//   php -r '$k=sodium_crypto_sign_keypair();
//           echo "secret: ", bin2hex(sodium_crypto_sign_secretkey($k)), PHP_EOL;
//           echo "public: ", bin2hex(sodium_crypto_sign_publickey($k)), PHP_EOL;'
// Put the PUBLIC key in each disk's config.json as "update_pubkey".
define('MCA_UPDATE_DIR', '');
define('MCA_UPDATE_SIGN_KEY', '');

// --- worklog forwarding (optional) ---
// If you keep a work journal with its own HTTP API, the disk can file entries
// through this server so no journal token ever lives on the stick.
define('MCA_WORKLOG_URL', '');
define('MCA_WORKLOG_TOKEN', '');
