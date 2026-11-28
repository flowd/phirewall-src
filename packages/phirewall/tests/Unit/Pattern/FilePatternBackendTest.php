<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Tests\Pattern;

use Flowd\Phirewall\Pattern\FilePatternBackend;
use Flowd\Phirewall\Pattern\PatternEntry;
use Flowd\Phirewall\Pattern\PatternKind;
use Flowd\Phirewall\Pattern\SnapshotBlocklistMatcher;
use Flowd\Phirewall\Tests\Support\TemporaryFiles;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

final class FilePatternBackendTest extends TestCase
{
    use TemporaryFiles;

    public function testConsumeParsesEntriesAndReturnsSnapshotWithVersion(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);

        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::CIDR, '198.51.100.0/24', addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::PATH_PREFIX, '/admin', addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::HEADER_EXACT, 'bad-bot', target: 'User-Agent', addedAt: $now));

        $patternSnapshot = $filePatternBackend->consume();

        $this->assertSame($file, $patternSnapshot->source);
        $this->assertNotEmpty($patternSnapshot->version);
        $this->assertCount(4, $patternSnapshot->entries);

        $kinds = array_map(static fn(PatternEntry $patternEntry): PatternKind => $patternEntry->kind, $patternSnapshot->entries);
        $this->assertContains(PatternKind::IP, $kinds);
        $this->assertContains(PatternKind::CIDR, $kinds);
        $this->assertContains(PatternKind::PATH_PREFIX, $kinds);
        $this->assertContains(PatternKind::HEADER_EXACT, $kinds);
    }

    public function testAppendMergesAndPrunesExpired(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static function () use (&$now): int {
            return $now;
        });

        // Add with TTL and ensure it is pruned on subsequent read
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.50', expiresAt: $now + 10, addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.50', expiresAt: $now + 20, addedAt: $now + 5)); // merge extends expiry

        $now = 1_700_000_021; // advance past expiry
        $filePatternBackend->pruneExpired();

        $patternSnapshot = $filePatternBackend->consume();
        $this->assertCount(0, $patternSnapshot->entries, 'Expired entry should be pruned');
    }

    public function testIgnoresCommentsAndBlankLines(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => 1_700_000_000);

        $this->temporaryFile('patterns.txt', "#comment\n;note\n\n" . PatternKind::IP->value . "|203.0.113.77|||1700000000\n");

        $patternSnapshot = $filePatternBackend->consume();
        $this->assertCount(1, $patternSnapshot->entries);
        $this->assertSame('203.0.113.77', $patternSnapshot->entries[0]->value);
    }

    /**
     * When the modification time is unchanged, consume() must reuse the
     * previously built snapshot instead of reopening and reparsing the file.
     */
    public function testConsumeReusesSnapshotWhileModificationTimeUnchanged(): void
    {
        $file = $this->temporaryFile('patterns.txt', PatternKind::IP->value . "|203.0.113.10|||1700000000\n", 1_700_000_000);

        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => 1_700_000_000);

        $first = $filePatternBackend->consume();
        $second = $filePatternBackend->consume();

        $this->assertSame($first, $second, 'Unchanged mtime must return the identical cached snapshot');
    }

    /**
     * A later modification time must invalidate the cache so consume()
     * reparses and reflects the new file content.
     */
    public function testConsumeReparsesWhenModificationTimeAdvances(): void
    {
        $file = $this->temporaryFile('patterns.txt', PatternKind::IP->value . "|203.0.113.10|||1700000000\n", 1_700_000_000);

        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => 1_700_000_000);

        $first = $filePatternBackend->consume();
        $this->assertCount(1, $first->entries);

        // The next request of a long-running worker: the pattern file is now
        // the last file PHP asked about, so PHP remembers its time and size.
        $filePatternBackend->consume();

        // Replaced by another process, as an update is: the backend must not
        // rely on what PHP remembers.
        $this->replaceFromAnotherProcess(
            $file,
            PatternKind::IP->value . "|203.0.113.10|||1700000000\n" . PatternKind::IP->value . "|203.0.113.11|||1700000000\n",
            1_700_000_005,
        );

        $second = $filePatternBackend->consume();
        $this->assertNotSame($first, $second, 'Advanced mtime must produce a freshly parsed snapshot');
        $this->assertCount(2, $second->entries);
        $this->assertSame('1700000005:' . filesize($file), $second->version);
    }

    /**
     * A file given by its bare name has no directory the backend looks at
     * first, so the pattern file stays the file PHP asked about last from one
     * request of a long-running worker to the next.
     */
    public function testAFileGivenByItsBareNameIsReparsedAfterAnotherProcessReplacedIt(): void
    {
        $this->temporaryFile('patterns.txt', PatternKind::IP->value . "|203.0.113.10|||1700000000\n", 1_700_000_000);
        $workingDirectory = (string) getcwd();
        chdir($this->temporaryPath());
        try {
            $filePatternBackend = new FilePatternBackend('patterns.txt', now: static fn(): int => 1_700_000_000);
            // Twice: the first call loads classes, which makes PHP forget the file.
            $filePatternBackend->consume();
            $first = $filePatternBackend->consume();

            $this->replaceFromAnotherProcess(
                $this->temporaryPath('patterns.txt'),
                PatternKind::IP->value . "|203.0.113.11|||1700000000\n",
                1_700_000_005,
            );

            $second = $filePatternBackend->consume();
        } finally {
            chdir($workingDirectory);
        }

        $this->assertCount(1, $first->entries);
        $this->assertSame('203.0.113.10', $first->entries[0]->value);
        $this->assertSame('203.0.113.11', $second->entries[0]->value);
        $this->assertSame('1700000005:' . filesize($this->temporaryPath('patterns.txt')), $second->version);
    }

    /**
     * When an entry expires on an otherwise-unchanged file, the reuse gate
     * must break at the entry's expiry so the expired pattern stops being surfaced
     * (and the version changes so version-keyed consumers, e.g. the compiled
     * matcher, rebuild instead of keeping the stale entry).
     */
    public function testConsumeDropsExpiredEntryOnUnchangedFile(): void
    {
        // kind|value|target|expiresAt|addedAt — expires at 1_700_000_010.
        $file = $this->temporaryFile('patterns.txt', PatternKind::IP->value . "|203.0.113.10||1700000010|1700000000\n", 1_700_000_000);

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static function () use (&$now): int {
            return $now;
        });

        $beforeExpiry = $filePatternBackend->consume();
        $this->assertCount(1, $beforeExpiry->entries, 'Entry is live before its expiry');
        $this->assertSame(
            $beforeExpiry,
            $filePatternBackend->consume(),
            'A pending-but-not-reached expiry must not defeat snapshot reuse',
        );

        // Advance the clock past the entry's expiry WITHOUT touching the file.
        $now = 1_700_000_011;
        $afterExpiry = $filePatternBackend->consume();

        $this->assertCount(0, $afterExpiry->entries, 'Expired entry must not be surfaced on an unchanged file');
        $this->assertNotSame(
            $beforeExpiry->version,
            $afterExpiry->version,
            'Version must change when an entry expires so version-keyed consumers recompile',
        );
    }

    /**
     * A same-instance write must invalidate the consume() cache, so the next read
     * reflects it even when the rewritten file's mtime collides with the cached one
     * (whole-second filesystem granularity) — an mtime-only gate would mask it.
     */
    public function testConsumeReflectsWriteWithinSameSecond(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);

        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));
        touch($file, $now);

        $first = $filePatternBackend->consume();
        $this->assertCount(1, $first->entries);

        // Append again and pin the mtime to the same second to force a collision.
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.11', addedAt: $now));
        touch($file, $now);

        $second = $filePatternBackend->consume();
        $this->assertCount(2, $second->entries, 'A same-second self-write must not be masked by the consume() cache');
    }

    public function testConsumeReflectsAnotherProcessWriteWithinSameSecond(): void
    {
        $file = $this->temporaryFile('patterns.txt', PatternKind::IP->value . "|203.0.113.10|||1700000000\n", 1_700_000_000);
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => 1_700_000_000);
        // Twice: the first call loads classes, which makes PHP forget the file.
        $filePatternBackend->consume();

        $first = $filePatternBackend->consume();

        // Another process appends in the same second: the time stays, the size grows.
        $this->replaceFromAnotherProcess(
            $file,
            PatternKind::IP->value . "|203.0.113.10|||1700000000\n" . PatternKind::IP->value . "|203.0.113.11|||1700000000\n",
            1_700_000_000,
        );

        $second = $filePatternBackend->consume();
        $this->assertCount(1, $first->entries);
        $this->assertCount(2, $second->entries);
        $this->assertNotSame($first->version, $second->version);
    }

    public function testSnapshotMatcherAppliesASameSecondWriteOfTheSameBackend(): void
    {
        $file = $this->temporaryPath('patterns.txt');
        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));
        touch($file, $now);
        $snapshotBlocklistMatcher = new SnapshotBlocklistMatcher($filePatternBackend);
        $before = $snapshotBlocklistMatcher->match($this->request('203.0.113.11'))->isMatch();

        // The matcher compiles once per snapshot version.
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.11', addedAt: $now));
        touch($file, $now);

        $this->assertFalse($before);
        $this->assertTrue($snapshotBlocklistMatcher->match($this->request('203.0.113.11'))->isMatch());
    }

    /**
     * M3 — auto-created parent directories must drop from the legacy world-writable
     * 0777 to an owner-only 0700 so pattern data is not exposed to co-tenants.
     */
    public function testAppendCreatesMissingDirectoryWithOwnerOnlyPermissions(): void
    {
        $file = $this->temporaryPath('nested/deep/patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);

        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));

        $this->assertDirectoryExists($this->temporaryPath('nested/deep'));
        $this->assertSame(0700, fileperms($this->temporaryPath('nested/deep')) & 0777);
    }

    /**
     * M6 — the full-rewrite path writes through a temp file and renames it onto the
     * target. After a rewrite the new content must be present and no temp artifact
     * may linger in the directory.
     */
    public function testPruneExpiredRewritesAtomicallyWithoutLeavingTempArtifacts(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static function () use (&$now): int {
            return $now;
        });

        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.99', expiresAt: $now + 10, addedAt: $now));

        $now = 1_700_000_021; // second entry expires
        $filePatternBackend->pruneExpired();

        $contents = file_get_contents($file);
        $this->assertIsString($contents);
        $this->assertNotSame('', $contents, 'Surviving entries mean the file must never be left empty');
        $this->assertStringContainsString('203.0.113.10', $contents);
        $this->assertStringNotContainsString('203.0.113.99', $contents);

        foreach ($this->entriesIn($this->temporaryPath()) as $entry) {
            $this->assertStringNotContainsString('.tmp.', basename($entry), 'Atomic rewrite must not leave a temp file behind');
        }
    }

    /**
     * M6 — crash-safety: if the new content cannot be written, the live file must keep
     * its previous content. The legacy ftruncate(0)+fwrite would have already emptied
     * the file at this point. A read-only directory makes the temp-file creation fail,
     * standing in for an interrupted write.
     */
    public function testFailedRewriteKeepsPreviousContentIntact(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));

        $original = file_get_contents($file);
        $this->assertIsString($original);
        $this->assertStringContainsString('203.0.113.10', $original);

        // Read-only directory: the existing file can still be opened for writing,
        // but the sibling temp file cannot be created, so the rename never happens.
        $directory = $this->temporaryPath();
        chmod($directory, 0500);
        if (is_writable($directory)) {
            chmod($directory, 0700);
            $this->markTestSkipped('This user writes to every directory, whatever its permissions (root).');
        }

        $thrown = null;
        try {
            $filePatternBackend->pruneExpired();
        } catch (\RuntimeException $runtimeException) {
            $thrown = $runtimeException;
        } finally {
            chmod($directory, 0700);
        }

        $this->assertInstanceOf(\RuntimeException::class, $thrown, 'A failed atomic write must surface as a RuntimeException');
        $this->assertStringContainsString('Failed to write temp pattern file', $thrown->getMessage());
        $this->assertSame($original, file_get_contents($file), 'A failed atomic write must not corrupt or empty the live file');
    }

    /**
     * M6 — writers serialize on a dedicated, never-renamed sidecar lock file. The
     * atomic rewrite swaps the live file's inode, so the lock cannot live on the
     * live file; the sidecar must be created and the live content stay correct.
     */
    public function testWritersSerializeOnSidecarLockFileAndPreserveContent(): void
    {
        $file = $this->temporaryPath('patterns.txt');

        $now = 1_700_000_000;
        $filePatternBackend = new FilePatternBackend($file, now: static fn(): int => $now);

        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.10', addedAt: $now));
        $filePatternBackend->append(new PatternEntry(PatternKind::IP, '203.0.113.11', addedAt: $now));

        $this->assertFileExists(
            $file . '.lock',
            'A sidecar .lock file must be created so the lock survives the rename that swaps the live inode'
        );

        $patternSnapshot = $filePatternBackend->consume();
        $values = array_map(static fn(PatternEntry $patternEntry): string => $patternEntry->value, $patternSnapshot->entries);
        $this->assertContains('203.0.113.10', $values);
        $this->assertContains('203.0.113.11', $values);
    }

    private function request(string $ip): ServerRequest
    {
        return new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => $ip]);
    }
}
