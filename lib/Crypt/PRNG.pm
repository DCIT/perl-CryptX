package Crypt::PRNG;

use strict;
use warnings;
our $VERSION = '0.093_001';

require Exporter; our @ISA = qw(Exporter); ### use Exporter 5.57 'import';
our %EXPORT_TAGS = ( all => [qw(random_bytes random_bytes_hex random_bytes_b64 random_bytes_b64u random_string random_string_from rand irand)] );
our @EXPORT_OK = ( @{ $EXPORT_TAGS{'all'} } );
our @EXPORT = qw();

use Carp;
$Carp::Internal{(__PACKAGE__)}++;
use CryptX;

### PERFORMANCE NOTE: string() and string_from() are deliberately written for speed - they are
### used for generating tokens / passwords / identifiers in hot paths. Compared to the earlier
### one-character-per-iteration loop string() is about 4x (8 chars), 6x (20 chars) and more than
### 20x (1000 chars) faster, string_from() about 1.2x to 3x. Before changing anything here please:
###  - benchmark before and after, with short (8-32) and long (1000+) outputs, with small and
###    large alphabets, and with alphabets containing wide (utf8) characters
###  - keep the algorithm intact: random bytes are requested in batches of 2 * $len, every index
###    is masked to the smallest "2**n - 1" covering the alphabet, and out-of-range indexes are
###    rejected (never use modulo, it makes the output biased). A PRNG created with an explicit
###    seed must keep producing the same strings and must consume the same number of random
###    bytes as before, otherwise seeded sequences change between releases (t/prng.t checks
###    this against a plain reference implementation)
###  - call $self->bytes() before allocating anything proportional to $len, it is the place
###    that croaks on an oversized request

sub string {
  my ($self, $len) = @_;

  # speed-optimized, see PERFORMANCE NOTE above
  # same result as string_from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", $len)
  $len = 20 unless defined $len;
  return unless $len > 0;
  $len = int($len) + 1 if $len != int($len); # fractional length rounds up (as it always did)

  my $l = $len * 2;
  my $rv = '';
  while (length($rv) < $len) {
    my $r = $self->bytes($l);
    # one tr/// pass does the whole job: index = byte & 0x3f (that is why the 62 characters
    # are listed 4 times, once per value of the two ignored top bits), indexes 62 and 63 are
    # rejected = the last 8 bytes of the search list have no replacement and /d deletes them
    $r =~ tr[\x00-\x3d\x40-\x7d\x80-\xbd\xc0-\xfd\x3e\x3f\x7e\x7f\xbe\xbf\xfe\xff]
            [A-Za-z0-9A-Za-z0-9A-Za-z0-9A-Za-z0-9]d;
    $rv .= $r;
  }
  return substr($rv, 0, $len);
}

sub string_from {
  my ($self, $chars, $len) = @_;

  # speed-optimized, see PERFORMANCE NOTE above
  $len = 20 unless defined $len;
  return unless $len > 0;
  return unless length($chars) > 0;
  $len = int($len) + 1 if $len != int($len); # fractional length rounds up (as it always did)

  my $max_index = length($chars) - 1;
  return if $max_index > 65535;

  my $mask;
  for my $n (1..31) {
    $mask = (1<<$n) - 1;
    last if $mask >= $max_index;
  }

  # one index = 1 byte (up to 256 characters) or 2 bytes big-endian; $and is the mask for 2 bytes
  my ($upck, $and) = ($max_index > 255) ? ("n*", pack("n", $mask)) : ("C*", pack("CC", $mask, $mask));
  my $l = $len * 2;

  # Two variants of the same loop below, the only difference is how a character is looked up:
  #  - long output:  split the alphabet once, array access is the cheapest lookup per character
  #  - short output: substr() saves the split, which would cost more than the whole loop; it is
  #    limited to short outputs as substr() on a utf8 alphabet is O(position), not O(1)
  # The split is intentionally done here - at function level and before the first bytes() call;
  # doing it later or in a nested block is measurably slower for large alphabets.
  my @ch;
  @ch = split(//, $chars) if $len > 32;

  my $r = $self->bytes($l); # first batch; has to stay before "x=" (croaks if $len is too large)
  $and x= $len;             # mask for the whole batch, applied by a single string-AND below;
                            # both operands are byte strings (beware of "use feature 'bitwise'")
  my ($rv, $count) = ('', 0);

  if (@ch) {
    LONG: while (1) {
      for my $i (unpack($upck, $r & $and)) {
        next if $i > $max_index;
        $rv .= $ch[$i];
        last LONG if ++$count >= $len;
      }
      $r = $self->bytes($l);
    }
  }
  else {
    SHORT: while (1) {
      for my $i (unpack($upck, $r & $and)) {
        next if $i > $max_index;
        $rv .= substr($chars, $i, 1);
        last SHORT if ++$count >= $len;
      }
      $r = $self->bytes($l);
    }
  }
  return $rv;
}

sub CLONE_SKIP { 1 } # prevent cloning

### FUNCTIONS

{
  ### stolen from Bytes::Random::Secure
  #
  # Instantiate our random number generator(s) inside of a lexical closure,
  # limiting the scope of the RNG object so it can't be tampered with.
  my $RNG_object = undef;
  my $fetch_RNG = sub { # Lazily, instantiate the RNG object, but only once.
    $RNG_object = Crypt::PRNG->new unless defined $RNG_object && ref($RNG_object) ne 'SCALAR';
    return $RNG_object;
  };

  ### PERFORMANCE NOTE: the function-style interface below is deliberately written for speed, for
  ### small requests the wrapper used to cost more than generating the random data. Therefore:
  ###  - $fetch_RNG is called only if there is no usable object, the test is inlined in every
  ###    wrapper: "$RNG_object && $$RNG_object" is false before the first use (undef), during
  ###    global destruction (undef again) and in a new thread, where CLONE_SKIP has turned the
  ###    object into a reference to undef. Do not shorten it to "$$RNG_object" - that dies
  ###    under "use strict" when $RNG_object is undef
  ###  - methods are called as plain functions (no method lookup); it is safe as the object is
  ###    always created here, so its class is known
  ### Please benchmark before and after any change and keep all wrappers in the same shape (the
  ### same code is in Crypt::PRNG::ChaCha20, ::Fortuna, ::RC4, ::Sober128 and ::Yarrow).
  sub rand(;$)                { return Crypt::PRNG::double(     ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub irand()                 { return Crypt::PRNG::int32(      ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->())) }
  sub random_bytes($)         { return Crypt::PRNG::bytes(      ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub random_bytes_hex($)     { return Crypt::PRNG::bytes_hex(  ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub random_bytes_b64($)     { return Crypt::PRNG::bytes_b64(  ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub random_bytes_b64u($)    { return Crypt::PRNG::bytes_b64u( ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub random_string_from($;$) { return Crypt::PRNG::string_from(($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
  sub random_string(;$)       { return Crypt::PRNG::string(     ($RNG_object && $$RNG_object ? $RNG_object : $fetch_RNG->()), @_) }
}

1;

=pod

=head1 NAME

Crypt::PRNG - Cryptographically secure random number generator

=head1 SYNOPSIS

   ### Functional interface:
   use Crypt::PRNG qw(random_bytes random_bytes_hex random_bytes_b64 random_bytes_b64u
                      random_string random_string_from rand irand);

   my $octets = random_bytes(45);
   my $hex_string = random_bytes_hex(45);
   my $base64_string = random_bytes_b64(45);
   my $base64url_string = random_bytes_b64u(45);
   my $alphanumeric_string = random_string(30);
   my $string = random_string_from('ACGT', 64);
   my $floating_point_number_0_to_1 = rand;
   my $floating_point_number_0_to_88 = rand(88);
   my $unsigned_32bit_int = irand;

   ### OO interface:
   use Crypt::PRNG;

   my $prng = Crypt::PRNG->new;  # defaults to ChaCha20
   my $rc4_prng = Crypt::PRNG->new("RC4");
   my $seeded_prng = Crypt::PRNG->new("RC4", "some data used for seeding PRNG");

   my $octets = $prng->bytes(45);
   my $hex_string = $prng->bytes_hex(45);
   my $base64_string = $prng->bytes_b64(45);
   my $base64url_string = $prng->bytes_b64u(45);
   my $alphanumeric_string = $prng->string(30);
   my $string = $prng->string_from('ACGT', 64);
   my $floating_point_number_0_to_1 = $prng->double;
   my $floating_point_number_0_to_88 = $prng->double(88);
   my $unsigned_32bit_int = $prng->int32;

=head1 DESCRIPTION

Provides an interface to several pseudo-random number generators (thread-safe
and fork-safe). The default algorithm is ChaCha20.

=head1 EXPORT

Nothing is exported by default.

You can export selected functions:

  use Crypt::PRNG qw(random_bytes random_string);

Or all of them at once:

  use Crypt::PRNG ':all';

=head1 FUNCTIONS

For all C<random_bytes*> functions and the corresponding C<bytes*> methods,
C<$length> must not be greater than C<1000000000>.

=head2 random_bytes

   my $octets = random_bytes($length);
   # $length .. [integer] number of random bytes to generate

Returns C<$length> random octets as a binary string.

=head2 random_bytes_hex

   my $hex_string = random_bytes_hex($length);
   # $length .. [integer] number of random bytes (output string will be 2x longer)

Returns C<$length> random octets encoded as a lowercase hexadecimal string.

=head2 random_bytes_b64

   my $base64_string = random_bytes_b64($length);
   # $length .. [integer] number of random bytes to encode

Returns C<$length> random octets encoded as a Base64 string.

=head2 random_bytes_b64u

   my $base64url_string = random_bytes_b64u($length);
   # $length .. [integer] number of random bytes to encode

Returns C<$length> random octets encoded as a Base64 URL-safe string (RFC 4648 section 5).

=head2 random_string_from

   my $string = random_string_from($range, $length);
   # $range  .. [string] alphabet of allowed characters
   # $length .. [integer] optional, number of characters (DEFAULT: 20)
   #e.g.
   my $dna_string = random_string_from("ABCD", 10);

Returns a random string of C<$length> characters chosen from C<$range>.
The alphabet must contain between 1 and 65536 characters; longer alphabets
return C<undef>.

=head2 random_string

   my $alphanumeric_string = random_string($length);
   # $length .. [integer] optional, number of characters (DEFAULT: 20)
   #or
   my $default_alphanumeric_string = random_string;  # default length = 20

Like C<random_string_from>, but C<$range> is fixed to
C<'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'>.

=head2 rand

   my $n = rand;
   #or
   my $limited_n = rand($limit);
   # $limit .. [number] optional, upper bound (exclusive)

Returns a random floating-point number in the range C<[0,1)> if called without
an argument, or C<[0,$limit)> if C<$limit> is given.
If C<$limit> is C<0>, this behaves as if no limit was given and returns a
value in C<[0,1)>, matching Perl's built-in C<rand>.

=head2 irand

   my $i = irand;

Returns a random unsigned 32-bit integer in the range C<0 .. 0xFFFFFFFF>.

=head1 METHODS

Unless noted otherwise, assume C<$prng> is an existing PRNG object created via
C<new>, for example:

   my $prng = Crypt::PRNG->new;

=head2 new

   my $prng = Crypt::PRNG->new;  # defaults to ChaCha20
   #or
   my $prng = Crypt::PRNG->new($alg);
   #or
   my $prng = Crypt::PRNG->new($alg, $seed);

   # $alg  ... [string] algorithm name: 'ChaCha20' (DEFAULT), 'Fortuna', 'RC4' (legacy; compatibility only), 'Sober128' or 'Yarrow'
   # $seed ... [binary string] optional, initial entropy for seeding the PRNG

If C<$seed> is not given, the PRNG is automatically seeded with 40 bytes
obtained via libtomcrypt's C<rng_get_bytes()> platform RNG logic.

If C<$seed> is specified it must be non-empty for all algorithms. RC4 is
provided for legacy compatibility only, is not recommended for new designs, and
requires a seed of at least 5 bytes.

=head2 add_entropy

  my $prng = Crypt::PRNG->new;
  $prng->add_entropy($random_data);
  #or
  $prng->add_entropy();

If called without parameter it uses 40 bytes obtained via libtomcrypt's
C<rng_get_bytes()> platform RNG logic.

B<Note:> You probably do not need this function. The module seeds itself on
initialization and reseeds after fork and thread creation.

=head2 bytes

   my $octets = $prng->bytes($length);

See L<random_bytes|/random_bytes>

=head2 bytes_hex

   my $hex_string = $prng->bytes_hex($length);

See L<random_bytes_hex|/random_bytes_hex>

=head2 bytes_b64

   my $base64_string = $prng->bytes_b64($length);

See L<random_bytes_b64|/random_bytes_b64>

=head2 bytes_b64u

   my $base64url_string = $prng->bytes_b64u($length);

See L<random_bytes_b64u|/random_bytes_b64u>

=head2 string

   my $alphanumeric_string = $prng->string($length);
   #or
   my $default_alphanumeric_string = $prng->string;  # default length = 20

See L<random_string|/random_string>

=head2 string_from

   my $string = $prng->string_from($range, $length);  # default length = 20

See L<random_string_from|/random_string_from>

=head2 double

   my $n = $prng->double;
   #or
   my $limited_n = $prng->double($limit);

See L<rand|/rand>

=head2 int32

   my $i = $prng->int32;

See L<irand|/irand>

=head1 SEE ALSO

L<Crypt::PRNG::ChaCha20>, L<Crypt::PRNG::Fortuna>, L<Crypt::PRNG::RC4>,
L<Crypt::PRNG::Sober128>, L<Crypt::PRNG::Yarrow>

For generating random UUIDs see L<Crypt::Misc/random_v4uuid> and L<Crypt::Misc/random_v7uuid>.

=cut
