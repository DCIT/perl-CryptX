use strict;
use warnings;
use Test::More tests => 102;

use Crypt::PRNG qw(random_bytes random_bytes_hex random_bytes_b64 random_bytes_b64u random_string random_string_from rand irand);

{
  package Local::PRNGName;
  use overload '""' => sub { 'ChaCha20' }, fallback => 1;
}

my $r = Crypt::PRNG->new();
ok($r, 'new');

{
 my $sum = 0;
 $sum += $r->double for (1..1000);
 my $avg = $sum/1000;
 ok($avg>0.4 && $avg<0.6, "rand $avg");
}

{
 my $sum = 0;
 $sum += $r->double(-180) for (1..1000);
 my $avg = $sum/1000;
 ok($avg>-100 && $avg<-80, "rand $avg");
}

{
 my $sum = 0;
 $sum += $r->int32 for (1..1000);
 my $avg = $sum/1000;
 ok($avg>2**30 && $avg<2**32, "rand $avg");
}

{
 my $sum = 0;
 $sum += rand(80) for (1..1000);
 my $avg = $sum/1000;
 ok($avg>30 && $avg<50, "rand $avg");
}

{
 my $sum = 0;
 $sum += rand(-180) for (1..1000);
 my $avg = $sum/1000;
 ok($avg>-100 && $avg<-80, "rand $avg");
}

{
 my $sum = 0;
 $sum += irand for (1..1000);
 my $avg = $sum/1000;
 ok($avg>2**30 && $avg<2**32, "rand $avg");
}

{
  like($r->string(45), qr/^[A-Z-a-z0-9]+$/, 'string');
  like($r->string_from("ABC,.-", 45), qr/^[ABC,\,\.\-]+$/, 'string');
  is(length $r->bytes(55), 55, "bytes");
  like($r->bytes_hex(55),  qr/^[0-9A-Fa-f]{110}$/,    "bytes_hex");
  like($r->bytes_b64(60),  qr/^[A-Za-z0-9+\/=]{80}$/, "bytes_b64");
  like($r->bytes_b64u(60), qr/^[A-Za-z0-9_-]{80}$/,   "bytes_b64u");

  like(random_string(45), qr/^[A-Z-a-z0-9]+$/, 'string');
  like(random_string_from("ABC,.-", 45), qr/^[ABC,\,\.\-]+$/, 'string');
  is(length random_bytes(55), 55, "bytes");
  like(random_bytes_hex(55),  qr/^[0-9A-Fa-f]{110}$/,    "bytes_hex");
 like(random_bytes_b64(60),  qr/^[A-Za-z0-9+\/=]{80}$/, "bytes_b64");
 like(random_bytes_b64u(60), qr/^[A-Za-z0-9_-]{80}$/,   "bytes_b64u");
}

{
  for my $len (1..6) {
    is(length($r->bytes_b64($len)), 4 * int(($len + 2) / 3), "bytes_b64 length $len");
    is(length($r->bytes_b64u($len)), 4 * int(($len + 2) / 3) - (($len % 3) ? (3 - $len % 3) : 0), "bytes_b64u length $len");
  }
}

{
  is(length($r->bytes(0)), 0, 'method bytes zero');
  is(length($r->bytes_hex(0)), 0, 'method bytes_hex zero');
  is(length($r->bytes_b64(0)), 0, 'method bytes_b64 zero');
  is(length($r->bytes_b64u(0)), 0, 'method bytes_b64u zero');
  is(length(random_bytes(0)), 0, 'func random_bytes zero');
  is(length(random_bytes_hex(0)), 0, 'func random_bytes_hex zero');
  is(length(random_bytes_b64(0)), 0, 'func random_bytes_b64 zero');
  is(length(random_bytes_b64u(0)), 0, 'func random_bytes_b64u zero');
}

{
  my @invalid_len = (
    [-1, '-1'],
    ['18446744073709551616', 'too large'],
  );
  for my $spec (@invalid_len) {
    my ($len, $label) = @$spec;
    for my $call (
      [sub { $r->bytes($len) }, "method bytes $label"],
      [sub { $r->bytes_hex($len) }, "method bytes_hex $label"],
      [sub { $r->bytes_b64($len) }, "method bytes_b64 $label"],
      [sub { $r->bytes_b64u($len) }, "method bytes_b64u $label"],
      [sub { random_bytes($len) }, "func random_bytes $label"],
      [sub { random_bytes_hex($len) }, "func random_bytes_hex $label"],
      [sub { random_bytes_b64($len) }, "func random_bytes_b64 $label"],
      [sub { random_bytes_b64u($len) }, "func random_bytes_b64u $label"],
    ) {
      my ($code, $name) = @$call;
      eval { $code->(); 1 };
      like($@, qr/^FATAL: output_len too large\b/, "$name croaks cleanly");
    }
  }
}

{
  my $obj = bless {}, 'Local::PRNGName';
  isa_ok(Crypt::PRNG->new($obj), 'Crypt::PRNG', 'stringifiable algorithm name');

  for my $spec (
    [undef, 'undef'],
    [[], 'arrayref'],
    [1, 'numeric'],
  ) {
    my ($alg, $label) = @$spec;
    eval { Crypt::PRNG->new($alg); 1 };
    like($@, qr/^FATAL: (?:invalid PRNG name|find_prng failed for '1')/, "new($label) error");
  }
}

{
  my $p = Crypt::PRNG->new;
  eval { $p->add_entropy("some extra entropy data") };
  is($@, '', "add_entropy with explicit data");
  eval { $p->add_entropy() };
  is($@, '', "add_entropy auto-seed");
  is(length($p->bytes(16)), 16, "bytes work after add_entropy");
}

{
  is($r->string_from("A" x 65536, 8), "A" x 8, 'string_from accepts 65536-char alphabet');
  ok(!defined $r->string_from("A" x 65537, 8), 'string_from rejects alphabet > 65536 chars');
  is(length($r->string_from("ABCD", 1024)), 1024, 'string_from large output');
}

{
  for my $alg (qw(ChaCha20 Fortuna Sober128 Yarrow)) {
    my $prng = eval { Crypt::PRNG->new($alg, 'A') };
    ok($prng, "$alg accepts 1-byte seed");
  }

  for my $alg (qw(ChaCha20 Fortuna RC4 Sober128 Yarrow)) {
    eval { Crypt::PRNG->new($alg, ''); 1 };
    like($@, qr/^FATAL: PRNG_add_entropy failed:/, "$alg rejects empty seed");
  }

  for my $len (1..4) {
    eval { Crypt::PRNG->new('RC4', 'A' x $len); 1 };
    like($@, qr/^FATAL: PRNG_ready failed:/, "RC4 rejects $len-byte seed");
  }

  my $rc4 = eval { Crypt::PRNG->new('RC4', 'A' x 5) };
  ok($rc4, 'RC4 accepts 5-byte seed');
}

{
  # string() and string_from() are optimized for speed. For a PRNG with an explicit seed they still
  # have to return the same strings and consume the same number of random bytes as this plain
  # (slow) reference implementation - otherwise seeded sequences would change between releases.
  my $reference = sub {
    my ($prng, $chars, $len) = @_;
    my @ch = split(//, $chars);
    my $max_index = $#ch;
    my $mask;
    for my $n (1..31) {
      $mask = (1<<$n) - 1;
      last if $mask >= $max_index;
    }
    my $upck = ($max_index > 255) ? "n*" : "C*";
    my ($rv, $ri, @r) = ('', 0);
    while (length($rv) < $len) {
      if ($ri >= @r) {
        @r = unpack($upck, $prng->bytes($len * 2));
        $ri = 0;
      }
      my $i = $r[$ri++] & $mask;
      next if $i > $max_index;
      $rv .= $ch[$i];
    }
    return $rv;
  };
  my $alnum = join('', 'A'..'Z', 'a'..'z', '0'..'9');
  my @alphabets = (
    "A", "ACGT", "0123456789", "ABC,.-",
    join('', map { chr } 33..126),      #  94 characters
    join('', map { chr } 0..255),       # 256 characters = the largest alphabet with 1-byte index
    "xyz" x 100,                        # 300 characters = 2-byte index
  );
  # 512 wide characters (not on perl 5.6 where split // dies with "Split loop" on such a string)
  push @alphabets, join('', map { chr } 0x100..0x2FF) if $] >= 5.008;
  for my $alg (qw(ChaCha20 Fortuna RC4 Sober128 Yarrow)) {
    my $seed = "seed for string + string_from tests";
    my ($p1, $p2) = (Crypt::PRNG->new($alg, $seed), Crypt::PRNG->new($alg, $seed));
    my $diff = 0;
    for my $len (1..40, 64, 100, 1000) {
      $diff++ if $p1->string($len) ne $reference->($p2, $alnum, $len);
      for my $chars (@alphabets) {
        $diff++ if $p1->string_from($chars, $len) ne $reference->($p2, $chars, $len);
      }
    }
    is($diff, 0, "$alg: string + string_from match the reference implementation");
    is($p1->bytes_hex(16), $p2->bytes_hex(16), "$alg: string + string_from consume the same random bytes as the reference");
  }

  is(length($r->string), 20, 'string default length');
  is(length($r->string_from("ABC")), 20, 'string_from default length');
  ok(!defined $r->string(0), 'string zero length');
  ok(!defined $r->string(-1), 'string negative length');
  ok(!defined $r->string_from("ABC", 0), 'string_from zero length');
  ok(!defined $r->string_from("", 8), 'string_from empty alphabet');

  # non-integer length is rounded up (and must not loop forever)
  is(length($r->string(2.5)), 3, 'string length 2.5');
  is(length($r->string(0.4)), 1, 'string length 0.4');
  is(length($r->string_from("ABC", 2.5)), 3, 'string_from length 2.5');
  is(length($r->string_from("ABC", 0.4)), 1, 'string_from length 0.4');

  my %seen;
  $seen{$_}++ for split(//, $r->string(20000));
  is(join('', sort keys %seen), join('', sort split(//, $alnum)), 'string uses all 62 alphanumeric characters and nothing else');

  # too long output has to croak before anything large gets allocated
  eval { $r->string(600_000_000); 1 };
  like($@, qr/^FATAL: output_len too large\b/, 'string too large croaks cleanly');
  eval { $r->string_from("ABC", 600_000_000); 1 };
  like($@, qr/^FATAL: output_len too large\b/, 'string_from too large croaks cleanly');
}
