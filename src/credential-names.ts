// What a variable's name says of what it holds. The one list of names a
// credential goes by: a second one, kept somewhere else, falls behind.

const WORDS = new Set(
  "PASSWORD PASSWORDS PASSWD PASS PASSPHRASE PWD SECRET SECRETS TOKEN TOKENS KEY KEYS APIKEY APIKEYS CREDENTIAL CREDENTIALS CREDS AUTH PAT DSN".split(" "),
);
// Written as one word with what comes before them: PGPASSWORD, DBPASSWD,
// NPMTOKEN. Not PASS, PWD, KEY or AUTH, which end ordinary words too (BYPASS,
// MONKEY): the names made of those are listed.
const ENDS = /(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|(?:API|SECRET|ACCESS|PRIVATE)KEY)S?$/;
const NAMES = new Set("SSHPASS PGPASS DBPASS DBPWD MYSQLPASS MYSQLPWD SMTPPASS MAILPASS FTPPASS USERPASS ROOTPASS ADMINPASS".split(" "));
// A file's place, a size, a name: said of a credential, not the credential.
const ABOUT = new Set(
  "SOCK SOCKET FILE FILES PATH DIR NAME HOST PORT TTL TYPE METHOD EXPIRY EXPIRES EXPIRATION LENGTH SIZE COUNT MAX MIN LIMIT PUBLIC".split(" "),
);
// An address that holds its password.
const ADDRESS =
  /^(?:(?:\w+_)?(?:DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|AMQP|RABBITMQ|SENTRY)_UR[IL]|(?:\w+_)?CONN(?:ECTION)?_?STR(?:ING)?)$/;

/** Is a variable of this name one that holds a credential? */
export function namesCredential(name: string): boolean {
  if (/^(?:OLD)?PWD$/.test(name)) return false;
  const words = name
    .replace(/([a-z\d])([A-Z])/g, "$1_$2")
    .toUpperCase()
    .split("_");
  if (ADDRESS.test(words.join("_"))) return true;
  return words.some((w) => WORDS.has(w) || NAMES.has(w) || ENDS.test(w)) && !words.some((w) => ABOUT.has(w));
}
