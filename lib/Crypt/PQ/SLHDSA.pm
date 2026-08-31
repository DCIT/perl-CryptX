package Crypt::PQ::SLHDSA;

use strict;
use warnings;
our $VERSION = '0.088_005';

require Exporter; our @ISA = qw(Exporter); ### use Exporter 5.57 'import';
our %EXPORT_TAGS = ( all => [qw( )] );
our @EXPORT_OK = ( @{ $EXPORT_TAGS{'all'} } );
our @EXPORT = qw();

use Carp;
$Carp::Internal{(__PACKAGE__)}++;
use CryptX;
use Crypt::Digest qw(digest_data_b64u);
use Crypt::Misc qw(read_rawfile encode_b64u decode_b64u pem_to_der der_to_pem);

sub new {
  my ($class, @args) = @_;
  my $self = $class->_new();
  return $self unless @args;
  return $self->import_key(@args);
}

sub import_key {
  my ($self, $key, $password) = @_;
  local $SIG{__DIE__} = \&CryptX::_croak;
  croak "FATAL: undefined key" unless defined $key;

  if (ref($key) eq 'HASH') {
    # JWK-like structure, draft-ietf-cose-sphincs-plus e.g.
    # {"kty":"AKP","alg":"SLH-DSA-SHA2-128s","pub":"...","priv":"..."}
    return $self->_import_jwk($key) if $key->{kty};
    croak "FATAL: unexpected SLH-DSA key hash";
  }

  my $data;
  if (ref($key) eq 'SCALAR') {
    $data = $$key;
  }
  elsif (-f $key) {
    $data = read_rawfile($key);
  }
  else {
    croak "FATAL: non-existing file '$key'";
  }
  croak "FATAL: invalid key data" unless $data;

  if ($data =~ /-----BEGIN (PUBLIC|PRIVATE|ENCRYPTED PRIVATE) KEY-----(.+?)-----END (PUBLIC|PRIVATE|ENCRYPTED PRIVATE) KEY-----/s) {
    return $self->_import_pem($data, $password);
  }
  elsif ($data =~ /-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s) {
    return $self->_import_pem($data, undef);
  }
  elsif ($data =~ /^\s*(\{.*?\})\s*$/s) { # JSON
    return $self->_import_jwk(CryptX::_decode_json("$1"));
  }
  else {
    my $rv = eval { $self->_import($data) }                  ||
             eval { $self->_import_pkcs8($data, $password) } ||
             eval { $self->_import_x509($data) };
    return $rv if $rv;
  }
  croak "FATAL: invalid or unsupported SLH-DSA key format";
}

sub export_key_pem {
  my ($self, $type, $password, $cipher) = @_;
  local $SIG{__DIE__} = \&CryptX::_croak;
  my $key = $self->export_key_der($type||'');
  return unless $key;
  if ($type eq 'private') {
    croak "FATAL: export_key_pem: password-protected PEM is not supported for PKCS#8 keys yet, see the export_key_pem documentation" if defined $password;
    return der_to_pem($key, "PRIVATE KEY");
  }
  return der_to_pem($key, "PUBLIC KEY") if $type eq 'public';
}

# draft-ietf-cose-sphincs-plus registers only the two NIST category 1 "small"
# parameter sets, one per hash family, so those are the only ones with an 'alg'
our %JWK_ALG = map { $_ => 1 } ('SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s');

sub _import_jwk {
  # kty=AKP, pub = PK.seed || PK.root (32 bytes),
  # priv = SK.seed || SK.prf || PK.seed || PK.root (64 bytes)
  my ($self, $h) = @_;
  croak "FATAL: unexpected SLH-DSA key hash" unless ref($h) eq 'HASH';
  my $kty = defined $h->{kty} ? $h->{kty} : '';
  croak "FATAL: unsupported JWK kty '$kty', expected 'AKP'" unless $kty eq 'AKP';
  my $alg = $h->{alg} or croak "FATAL: JWK is missing 'alg'";
  croak "FATAL: JWK is missing 'pub'" unless defined $h->{pub};

  return $self->import_key_raw(decode_b64u($h->{priv}), 'private', $alg) if defined $h->{priv};
  return $self->import_key_raw(decode_b64u($h->{pub}),  'public',  $alg);
}

sub export_key_jwk {
  my ($self, $type, $wanthash) = @_;
  local $SIG{__DIE__} = \&CryptX::_croak;
  my $kh = $self->key2hash;
  return unless $kh;
  croak "FATAL: no 'alg' is registered for $kh->{alg}, draft-ietf-cose-sphincs-plus covers only "
        . join(' and ', sort keys %JWK_ALG)
    unless $JWK_ALG{$kh->{alg}};
  if ($type && $type eq 'private') {
    croak "FATAL: not a private key" unless $kh->{priv};
    my $hash = {
      kty  => "AKP",
      alg  => $kh->{alg},
      pub  => encode_b64u(pack("H*", $kh->{pub})),
      priv => encode_b64u(pack("H*", $kh->{priv})),
    };
    return $wanthash ? $hash : CryptX::_encode_json($hash);
  }
  elsif ($type && $type eq 'public') {
    my $hash = {
      kty => "AKP",
      alg => $kh->{alg},
      pub => encode_b64u(pack("H*", $kh->{pub})),
    };
    return $wanthash ? $hash : CryptX::_encode_json($hash);
  }
  croak "FATAL: export_key_jwk invalid type '" . (defined $type ? $type : '') . "'";
}

sub export_key_jwk_thumbprint {
  my ($self, $hash_name) = @_;
  local $SIG{__DIE__} = \&CryptX::_croak;
  $hash_name ||= 'SHA256';
  my $h = $self->export_key_jwk('public', 1);
  # SLH-DSA thumbprints follow the RFC 9964 process: kty, alg and pub
  my $json = CryptX::_encode_json({ alg => $h->{alg}, kty => $h->{kty}, pub => $h->{pub} });
  return digest_data_b64u($hash_name, $json);
}

sub CLONE_SKIP { 1 } # prevent cloning

sub init_prehash {
  my ($self, $alg) = @_;
  if (ref $self) {
    croak "Usage: \$key->init_prehash()" unless @_ == 1;
    $alg = $self->algorithm;
    croak "FATAL: no key loaded" unless defined $alg;
  }
  else {
    croak "Usage: Crypt::PQ::SLHDSA->init_prehash(algorithm)" unless @_ == 2;
  }
  return _init_prehash($alg);
}

{
  package Crypt::PQ::SLHDSA::Prehash;

  sub addfile {
    my ($self, $file) = @_;
    $self->add(); # check for finalization before reading the file
    return Crypt::Digest::addfile($self, $file);
  }

  sub CLONE_SKIP { 1 }
}

1;

=pod

=head1 NAME

Crypt::PQ::SLHDSA - Post-quantum digital signature (FIPS 205, SLH-DSA / SPHINCS+)

=head1 SYNOPSIS

 use Crypt::PQ::SLHDSA;

 my $message = 'hello world';
 my $signer = Crypt::PQ::SLHDSA->new;
 $signer->generate_key('SLH-DSA-SHA2-128s');
 my $signature = $signer->sign_message($message);

 my $public_der = $signer->export_key_der('public');
 my $verifier = Crypt::PQ::SLHDSA->new(\$public_der);
 $verifier->verify_message($signature, $message) or die "ERROR";

=head1 DESCRIPTION

Stateless Hash-Based Digital Signature Algorithm (SLH-DSA, derived from
SPHINCS+) as standardised in NIST FIPS 205. SLH-DSA defines twelve "pure"
parameter sets along three axes: hash family (SHA-2 or SHAKE), security
strength (128/192/256 bits) and tradeoff (s = small signature, slower
signing; f = fast signing, larger signatures).

Pure parameter sets:

  SLH-DSA-SHA2-128s    SLH-DSA-SHA2-128f
  SLH-DSA-SHA2-192s    SLH-DSA-SHA2-192f
  SLH-DSA-SHA2-256s    SLH-DSA-SHA2-256f
  SLH-DSA-SHAKE-128s   SLH-DSA-SHAKE-128f
  SLH-DSA-SHAKE-192s   SLH-DSA-SHAKE-192f
  SLH-DSA-SHAKE-256s   SLH-DSA-SHAKE-256f

Pre-hash parameter sets (FIPS 205 HashSLH-DSA):

  HashSLH-DSA-SHA2-128s-with-SHA256
  HashSLH-DSA-SHA2-128f-with-SHA256
  HashSLH-DSA-SHA2-192s-with-SHA512
  HashSLH-DSA-SHA2-192f-with-SHA512
  HashSLH-DSA-SHA2-256s-with-SHA512
  HashSLH-DSA-SHA2-256f-with-SHA512
  HashSLH-DSA-SHAKE-128s-with-SHAKE128
  HashSLH-DSA-SHAKE-128f-with-SHAKE128
  HashSLH-DSA-SHAKE-192s-with-SHAKE256
  HashSLH-DSA-SHAKE-192f-with-SHAKE256
  HashSLH-DSA-SHAKE-256s-with-SHAKE256
  HashSLH-DSA-SHAKE-256f-with-SHAKE256

A pure variant and its HashSLH-DSA counterpart use the same raw key
material and have the same key and signature sizes. Each has its own
algorithm identifier and OID. L</import_key> reads the OID from DER or
PEM. With L</import_key_raw>, you supply the algorithm explicitly.

The loaded key selects how L</sign_message> and L</verify_message> process
the original message. Pure SLH-DSA signing reads the message twice, and
the Perl interface takes the whole message in one scalar. A HashSLH-DSA
key applies its pre-hash internally. For any of the twelve HashSLH-DSA
variants, use L</init_prehash> to process chunks, or pass an existing
digest to L</sign_hash> and L</verify_hash>.

I<Since: CryptX-0.100>

=head1 METHODS

=head2 new

 my $sig = Crypt::PQ::SLHDSA->new;
 my $sig = Crypt::PQ::SLHDSA->new($filename);
 my $sig = Crypt::PQ::SLHDSA->new(\$buffer_with_key);
 my $sig = Crypt::PQ::SLHDSA->new($filename, $password);

When called without arguments, returns an empty object on which
L</generate_key> or L</import_key> can be invoked. When called with a
filename or scalar reference, the key material is imported via
L</import_key>.

=head2 generate_key

Generates a new SLH-DSA key pair using the bundled C<chacha20> PRNG.
Pass the algorithm name or its dotted OID. Returns the object itself
(for chaining).

 $sig->generate_key('SLH-DSA-SHA2-128s');
 $sig->generate_key('SLH-DSA-SHAKE-256f');

B<NOTE:> the C<256s> and similar "small" parameter sets can take several
seconds (up to a minute) for a single signing operation. The C<128f>
variant is the cheapest.

=head2 make_key_from_seed

Generates a key pair B<deterministically> from the concatenation of
SLH-DSA's three inputs C<SK.seed || SK.prf || PK.seed>, FIPS 205
10.1. Each seed is C<n> bytes, so the input must be exactly C<3*n>
bytes long: 48 for the C<128*> parameter sets, 72 for C<192*>, 96 for
C<256*>. Mainly used for known-answer test vectors and reproducible
test setups; do not use a fixed or low-entropy seed in production.
Returns the object itself (for chaining).

 $sig->make_key_from_seed($seed, 'SLH-DSA-SHA2-128s');

=head2 import_key

Loads an SLH-DSA key in DER or PEM format. The parameter set is
auto-detected from the encoded OID.

 $sig->import_key($filename);
 $sig->import_key(\$buffer_with_key);
 $sig->import_key($filename, $password);

A JWK (draft-ietf-cose-sphincs-plus) is also accepted, either as a JSON string or as an
already decoded hashref:

 $sig->import_key(\$json_with_jwk);
 $sig->import_key($hashref_with_jwk);

The C<alg> member of the JWK selects the parameter set. It is matched like
any other parameter-set name, see L</supported_algorithms>, so a dotted OID
or a different spelling of the name is accepted too. Import is not limited
to the two parameter sets that L</export_key_jwk> supports: a JWK naming any
of the 24 parameter sets is imported, but only keys of those two can be
exported as a JWK again.

=head2 import_key_raw

Imports a raw (unencoded) SLH-DSA key. Both the key C<$type> and the
parameter set C<$alg> must be specified explicitly because raw key
material has no associated algorithm identifier.

 $sig->import_key_raw($pubkey,  'public',  'SLH-DSA-SHA2-128s');
 $sig->import_key_raw($privkey, 'private', 'SLH-DSA-SHA2-128s');

=head2 export_key_der

 my $private_der = $sig->export_key_der('private');
 my $public_der  = $sig->export_key_der('public');

=head2 export_key_pem

 my $private_pem = $sig->export_key_pem('private');
 my $public_pem  = $sig->export_key_pem('public');

B<Password protection is not supported> for these keys.

=head2 export_key_jwk

Returns the key as a JWK (JSON Web Key) - a JSON string, or a hashref when the
second argument is true.

 my $private_jwk = $sig->export_key_jwk('private');
 my $public_jwk  = $sig->export_key_jwk('public');
 my $hashref     = $sig->export_key_jwk('public', 1);

 # returns JSON like:
 {
   "kty":"AKP",              # Algorithm Key Pair
   "alg":"SLH-DSA-SHA2-128s",     # names the parameter set
   "pub":"...",              # base64url of the public key
   "priv":"..."              # base64url of SK.seed||SK.prf||PK.seed||PK.root
 }

CryptX supports JWK export for C<SLH-DSA-SHA2-128s> and C<SLH-DSA-SHAKE-128s>,
the two parameter sets named in draft-ietf-cose-sphincs-plus. For these sets,
C<pub> is C<PK.seed || PK.root> (32 bytes), and C<priv> is the full private
key C<SK.seed || SK.prf || PK.seed || PK.root> (64 bytes). Exporting any
other parameter set as a JWK raises an exception.

=head2 export_key_jwk_thumbprint

Returns the JWK thumbprint (RFC 7638) of the public key as a base64url string,
computed over C<kty>, C<alg> and C<pub> as RFC 9964 prescribes for C<AKP> keys.

 my $thumbprint = $sig->export_key_jwk_thumbprint;           # SHA256 (DEFAULT)
 my $thumbprint = $sig->export_key_jwk_thumbprint('SHA512');

=head2 export_key_raw

 my $private_bytes = $sig->export_key_raw('private');
 my $public_bytes  = $sig->export_key_raw('public');

=head2 sign_message

Signs the given message and returns the signature as a binary string.

 my $signature = $sig->sign_message($message);
 my $signature = $sig->sign_message($message, $context);

The optional context string (at most 255 bytes) provides domain
separation. The same context must be supplied to L</verify_message>.

=head2 sign_message_ex

Signs the message with caller-supplied C<$optrand>. For deterministic
signing, FIPS 205 Algorithm 19 uses C<PK.seed>, the first C<n> bytes
of the raw public key. For hedged signing, L</sign_message> generates
fresh randomness internally.

 my $n = $sig->sizes->{optrand};
 my $optrand = substr($sig->export_key_raw('public'), 0, $n);
 my $signature = $sig->sign_message_ex($message, $context, $optrand);

C<$context> may be C<undef> for the empty context. C<$optrand> length
must equal the parameter set's security parameter C<n>: 16 bytes for
the C<128*> variants, 24 for C<192*>, 32 for C<256*>.

=head2 verify_message

Returns C<1> if the signature is valid, C<0> otherwise.

 my $valid = $sig->verify_message($signature, $message);
 my $valid = $sig->verify_message($signature, $message, $context);

=head2 init_prehash

Computes a HashSLH-DSA message digest incrementally. Call C<init_prehash>
on a public or private HashSLH-DSA key, or pass its parameter-set name or
OID to the class method to start hashing before loading a key.

 my $stream = $key->init_prehash;
 $stream->add($first_chunk, $second_chunk);
 my $digest = $stream->done;
 my $signature = $key->sign_hash($digest, $context);

 my $file_digest = Crypt::PQ::SLHDSA
     ->init_prehash('HashSLH-DSA-SHA2-128f-with-SHA256')
     ->addfile($filename)->done;

C<add> accepts message bytes. C<addfile> accepts a filename or an open
binary filehandle. Both return the stream for chaining. C<done> finishes
the stream and returns the raw digest, including for an empty message.
SHA-256 and SHAKE128 produce 32 bytes, SHA-512 and SHAKE256 produce 64.
Start a new stream for each message. Pure SLH-DSA parameter sets have no
pre-hash and C<init_prehash> croaks for them.

=head2 sign_hash

Signs a precomputed digest with a private HashSLH-DSA key. Hash only the
original message, using the function and output length selected by the key.
Pass the raw digest bytes and the optional context (up to 255 bytes)
separately when signing or verifying.

 my $sig = $key->sign_hash($digest, $context);

=head2 sign_hash_ex

Like L</sign_hash>, with caller-supplied per-signature randomness. Use
C<undef> for the empty context. With the same key, context and C<$optrand>,
this produces the same signature as L</sign_message_ex> on the original
message. See L</sign_message_ex> for the C<PK.seed> value used for
deterministic signing and the required C<$optrand> length.

 my $sig = $key->sign_hash_ex($digest, $context, $optrand);

=head2 verify_hash

Verifies a HashSLH-DSA signature using the precomputed digest and the
signer's context. Returns C<1> for a valid signature and C<0> for a
mismatch, including an incorrect digest length. A pure SLH-DSA key
cannot be used with C<sign_hash>, C<sign_hash_ex> or C<verify_hash>.

 my $valid = $public_key->verify_hash($sig, $digest, $context);

=head2 algorithm

Returns the parameter-set name of the loaded key (e.g.
C<"SLH-DSA-SHA2-128s">), or C<undef> if no key is loaded.

=head2 supported_algorithms

Returns the list of all 24 SLH-DSA parameter-set names this build accepts:
the twelve pure parameter sets first, then the twelve HashSLH-DSA (pre-hash)
forms, each group ordered as in FIPS 205. Can be called as a class method, as
an object method, or as a plain function.

 my @algs = Crypt::PQ::SLHDSA->supported_algorithms;
 # ('SLH-DSA-SHA2-128s', 'SLH-DSA-SHA2-128f', ... 'SLH-DSA-SHAKE-256f',
 #  'HashSLH-DSA-SHA2-128s-with-SHA256', ... 'HashSLH-DSA-SHAKE-256f-with-SHAKE256')

Every returned name is valid wherever a parameter set is expected, i.e. in
L</generate_key>, L</make_key_from_seed>, L</import_key_raw> and L</sizes>.
These methods accept a dotted OID or a name. Name matching ignores case,
hyphens and underscores. L</algorithm> returns the canonical spelling.

=head2 sizes

Returns a hashref with the byte lengths fixed by an SLH-DSA parameter set.
Can be called as a class method with an explicit parameter set, as an
object method (the parameter set of the loaded key is used), or as a
plain function.

 my $s = Crypt::PQ::SLHDSA->sizes('SLH-DSA-SHAKE-128f');
 my $s = $pk->sizes;
 my $s = Crypt::PQ::SLHDSA::sizes('SLH-DSA-SHAKE-128f');

 # returns a hash like:
 {
   public_key  => 32,     # verification key, export_key_raw('public')
   private_key => 64,     # signing key, export_key_raw('private')
   signature   => 17088,  # output of sign_message
   keygen_seed => 48,     # $seed accepted by make_key_from_seed
   optrand     => 16,     # $optrand accepted by sign_message_ex
 }

Unlike ML-KEM and ML-DSA, every one of these lengths varies between
SLH-DSA parameter sets.

When called on an object with no key loaded returns C<undef>. An
explicit parameter-set argument is ignored when called on an object.

=head2 check_key

 my $ok = $key->check_key;

For a public key, checks the key type and length. For a private key,
also rebuilds the top Merkle tree and compares its root with the stored
root. This can take time for the small-signature parameter sets.

Returns C<1> if the key passes its consistency checks, C<0> if it fails,
and C<undef> if no key is loaded. An error running the check raises an
exception.

=head2 is_private

 my $rv = $sig->is_private;
 # 1 .. private key loaded
 # 0 .. public key loaded
 # undef .. no key loaded

=head2 key2hash

Returns a hashref with the key components, or C<undef> if no key is
loaded.

 my $hash = $sig->key2hash;

 # returns a hash like:
 {
   alg  => "SLH-DSA-SHA2-128s",
   pub  => "...",   # raw public key as a hexadecimal string
   priv => "...",   # raw private key as a hexadecimal string (or undef)
 }

=head1 SEE ALSO

=over

=item * L<https://csrc.nist.gov/pubs/fips/205/final> - FIPS 205, Stateless Hash-Based Digital Signature Standard

=item * L<Crypt::PQ::MLKEM>, L<Crypt::PQ::MLDSA>

=back

=cut
