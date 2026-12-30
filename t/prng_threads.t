use strict;
use warnings;
use Config;

BEGIN {
  # threads have to be loaded before Test::More
  if (!$Config{useithreads} || !eval { require threads; 1 }) {
    print "1..0 # SKIP ithreads not available\n";
    exit 0;
  }
}

use Test::More tests => 15;

use Crypt::PRNG;
use Crypt::PRNG::ChaCha20;
use Crypt::PRNG::Fortuna;
use Crypt::PRNG::RC4;
use Crypt::PRNG::Sober128;
use Crypt::PRNG::Yarrow;

# The function-style interface (random_bytes & co.) keeps one hidden PRNG object per package and
# its wrappers are optimized for speed. A new thread must not use the object of its parent
# (CLONE_SKIP turns it into a reference to undef), every wrapper has to notice that and create
# a new object.

my @mods = qw(Crypt::PRNG Crypt::PRNG::ChaCha20 Crypt::PRNG::Fortuna Crypt::PRNG::RC4 Crypt::PRNG::Sober128 Crypt::PRNG::Yarrow);

my @wrappers = ( # name, arguments, check of the returned value
  [ rand               => [],           sub { $_[0] >= 0 && $_[0] < 1 } ],
  [ irand              => [],           sub { $_[0] =~ /^\d+$/ } ],
  [ random_bytes       => [24],         sub { length($_[0]) == 24 } ],
  [ random_bytes_hex   => [8],          sub { $_[0] =~ /^[0-9a-f]{16}$/ } ],
  [ random_bytes_b64   => [9],          sub { $_[0] =~ /^[A-Za-z0-9+\/]{12}$/ } ],
  [ random_bytes_b64u  => [9],          sub { $_[0] =~ /^[A-Za-z0-9_-]{12}$/ } ],
  [ random_string      => [30],         sub { $_[0] =~ /^[A-Za-z0-9]{30}$/ } ],
  [ random_string_from => ["ACGT", 40], sub { $_[0] =~ /^[ACGT]{40}$/ } ],
);

# calls one wrapper of one module, returns '' or the description of the problem
sub problem {
  my ($mod, $w) = @_;
  my ($name, $args, $check) = @$w;
  no strict 'refs';
  my $v = eval { &{"${mod}::$name"}(@$args) };
  return "${mod}::$name: $@" if $@;
  return "${mod}::$name: unexpected value\n" unless defined $v && $check->($v);
  return '';
}

# all wrappers of all modules
sub problems {
  return join('', map { my $mod = $_; map { problem($mod, $_) } @wrappers } @mods);
}

# 16 random bytes (hex) from every module
sub samples {
  no strict 'refs';
  return map { unpack("H*", &{"${_}::random_bytes"}(16)) } @mods;
}

# runs the code in a new thread and returns its result (a list);
# a thread that died returns nothing, which must not be mistaken for "no problems"
sub in_thread {
  my ($code) = @_;
  my ($thr) = threads->create(sub { return ('done', $code->()) }); # list context = the thread returns a list
  my @r = $thr->join;
  return ("thread died\n") unless @r && $r[0] eq 'done';
  shift @r;
  return @r;
}

# Each wrapper is the very first call in its own thread - otherwise a wrapper called earlier
# would create the object and hide a broken one.
sub problems_one_by_one {
  my ($mod) = @_;
  return join('', map { my $w = $_; in_thread(sub { problem($mod, $w) }) } @wrappers);
}

my @seen;

# nothing has been used yet = there is no object at all
is(problems_one_by_one($_), '', "$_: every wrapper works as the very first call") for @mods;

is(problems(), '', 'parent');
push @seen, samples();

# from now on every module has its object, which gets cloned away in a new thread
is(problems_one_by_one($_), '', "$_: every wrapper works as the first call in a new thread") for @mods;

is(join('', in_thread(sub { return (problems(), in_thread(\&problems)) }), problems()), '', 'thread started from a thread + parent afterwards');

push @seen, in_thread(\&samples) for 1..3;
push @seen, samples();
my %count;
$count{$_}++ for @seen;
is(scalar(grep { $_ > 1 } values %count), 0, 'no duplicated output among ' . scalar(@seen) . ' samples from parent and threads');
