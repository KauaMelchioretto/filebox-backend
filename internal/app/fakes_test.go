package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// errBoom is the generic failure the fakes inject.
var errBoom = errors.New("boom")

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeUsers is an in-memory UserRepository.
type fakeUsers struct {
	mu        sync.Mutex
	byNick    map[string]domain.User
	createErr error
	getErr    error
	invites   *fakeInvites // consumed by CreateWithInvite; nil rejects every invite
}

func newFakeUsers() *fakeUsers { return &fakeUsers{byNick: map[string]domain.User{}} }

func (f *fakeUsers) Create(_ context.Context, u domain.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	k := strings.ToLower(u.Nickname)
	if _, ok := f.byNick[k]; ok {
		return domain.ErrNicknameTaken
	}
	f.byNick[k] = u
	return nil
}

func (f *fakeUsers) GetByNickname(_ context.Context, nickname string) (domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return domain.User{}, f.getErr
	}
	u, ok := f.byNick[strings.ToLower(nickname)]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return u, nil
}

func (f *fakeUsers) GetByID(_ context.Context, id string) (domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.byNick {
		if u.ID == id {
			return u, nil
		}
	}
	return domain.User{}, domain.ErrNotFound
}

// fakeHasher "hashes" by prefixing and counts calls.
type fakeHasher struct {
	mu       sync.Mutex
	hashes   int
	verifies int
	hashErr  error
}

func (h *fakeHasher) Hash(password string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hashes++
	if h.hashErr != nil {
		return "", h.hashErr
	}
	return "hash:" + password, nil
}

func (h *fakeHasher) Verify(password, encoded string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.verifies++
	rest, ok := strings.CutPrefix(encoded, "hash:")
	if !ok {
		return false, errors.New("malformed hash")
	}
	return rest == password, nil
}

func (h *fakeHasher) counts() (hashes, verifies int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hashes, h.verifies
}

// fakeKeys wraps a DEK by encoding the password, user id and key in clear text.
type fakeKeys struct {
	mu        sync.Mutex
	n         byte
	newErr    error
	wrapErr   error
	unwrapErr error
}

func (k *fakeKeys) NewDataKey() ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.newErr != nil {
		return nil, k.newErr
	}
	k.n++
	return bytes.Repeat([]byte{k.n}, 32), nil
}

func (k *fakeKeys) Wrap(password, userID string, dek []byte) ([]byte, error) {
	if k.wrapErr != nil {
		return nil, k.wrapErr
	}
	return []byte(password + "|" + userID + "|" + hex.EncodeToString(dek)), nil
}

func (k *fakeKeys) Unwrap(password, userID string, wrapped []byte) ([]byte, error) {
	if k.unwrapErr != nil {
		return nil, k.unwrapErr
	}
	parts := strings.Split(string(wrapped), "|")
	if len(parts) != 3 || parts[0] != password || parts[1] != userID {
		return nil, domain.ErrInvalidCredentials
	}
	return hex.DecodeString(parts[2])
}

// fakeSessions is an in-memory SessionStore.
type fakeSessions struct {
	mu        sync.Mutex
	n         int
	m         map[string]domain.Session
	createErr error
}

func newFakeSessions() *fakeSessions { return &fakeSessions{m: map[string]domain.Session{}} }

func (f *fakeSessions) Create(s domain.Session) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return "", f.createErr
	}
	f.n++
	tok := fmt.Sprintf("token-%d", f.n)
	f.m[tok] = s
	return tok, nil
}

func (f *fakeSessions) Get(token string) (domain.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.m[token]
	if !ok {
		return domain.Session{}, domain.ErrUnauthorized
	}
	s.DEK = bytes.Clone(s.DEK) // SessionStore.Get hands out a copy
	return s, nil
}

func (f *fakeSessions) Delete(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.m[token].DEK) // the store wipes its own copy
	delete(f.m, token)
}

func (f *fakeSessions) DeleteUser(userID, exceptToken string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for tok, s := range f.m {
		if s.UserID == userID && tok != exceptToken {
			clear(s.DEK)
			delete(f.m, tok)
			n++
		}
	}
	return n
}

func (f *fakeSessions) SetReauth(token string, at time.Time, recovery bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.m[token]; ok {
		s.ReauthAt = at
		if recovery {
			s.RecoveryAt = at
		}
		f.m[token] = s
	}
}

// fakeTickets is an in-memory TicketStore.
type fakeTickets struct {
	mu        sync.Mutex
	n         int
	m         map[string]domain.Ticket
	createErr error
}

func newFakeTickets() *fakeTickets { return &fakeTickets{m: map[string]domain.Ticket{}} }

func (f *fakeTickets) Create(t domain.Ticket) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return "", f.createErr
	}
	f.n++
	tok := fmt.Sprintf("ticket-%016d", f.n)
	f.m[tok] = t
	return tok, nil
}

func (f *fakeTickets) Take(ticket string) (domain.Ticket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.m[ticket]
	if !ok {
		return domain.Ticket{}, domain.ErrNotFound
	}
	delete(f.m, ticket)
	return t, nil
}

func (f *fakeTickets) DeleteUser(userID string) int {
	return f.deleteWhere(func(t domain.Ticket) bool { return t.UserID == userID })
}

func (f *fakeTickets) DeleteDocument(userID, documentID string) int {
	return f.deleteWhere(func(t domain.Ticket) bool { return t.UserID == userID && t.DocumentID == documentID })
}

func (f *fakeTickets) deleteWhere(match func(domain.Ticket) bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, t := range f.m {
		if match(t) {
			delete(f.m, k)
			n++
		}
	}
	return n
}

// fakeDocs is an in-memory DocumentRepository.
type fakeDocs struct {
	mu        sync.Mutex
	m         map[string]domain.Document
	createErr error
	getErr    error
	listErr   error
	deleteErr error
	usageErr  error
}

func newFakeDocs() *fakeDocs { return &fakeDocs{m: map[string]domain.Document{}} }

func (f *fakeDocs) Create(_ context.Context, d domain.Document) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	if blob := d.StorageID(); blob != d.ID && !f.referencedLocked(d.OwnerID, blob) {
		return domain.ErrNotFound
	}
	f.m[d.ID] = d
	return nil
}

// referencedLocked reports whether a document of owner uses blob. The caller holds f.mu.
func (f *fakeDocs) referencedLocked(owner, blob string) bool {
	for _, d := range f.m {
		if (owner == "" || d.OwnerID == owner) && d.StorageID() == blob {
			return true
		}
	}
	return false
}

func (f *fakeDocs) FindByDedupKey(_ context.Context, ownerID string, key []byte) (domain.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.m {
		if d.OwnerID == ownerID && len(key) > 0 && bytes.Equal(d.DedupKey, key) {
			return d, nil
		}
	}
	return domain.Document{}, domain.ErrNotFound
}

func (f *fakeDocs) Get(_ context.Context, ownerID, id string) (domain.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return domain.Document{}, f.getErr
	}
	d, ok := f.m[id]
	if !ok || d.OwnerID != ownerID {
		return domain.Document{}, domain.ErrNotFound
	}
	return d, nil
}

func (f *fakeDocs) List(_ context.Context, ownerID string) ([]domain.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []domain.Document
	for _, d := range f.m {
		if d.OwnerID == ownerID {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b domain.Document) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (f *fakeDocs) Delete(_ context.Context, ownerID, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return "", f.deleteErr
	}
	d, ok := f.m[id]
	if !ok || d.OwnerID != ownerID {
		return "", domain.ErrNotFound
	}
	delete(f.m, id)
	if f.referencedLocked("", d.StorageID()) {
		return "", nil
	}
	return d.StorageID(), nil
}

func (f *fakeDocs) Usage(_ context.Context, ownerID string) (domain.Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.usageErr != nil {
		return domain.Usage{}, f.usageErr
	}
	var u domain.Usage
	seen := map[string]bool{}
	for _, d := range f.m {
		if d.OwnerID == ownerID {
			u.Documents++
			u.OriginalBytes += d.Size
			if !seen[d.StorageID()] {
				seen[d.StorageID()] = true
				u.StoredBytes += d.StoredSize
			}
		}
	}
	return u, nil
}

func (f *fakeDocs) Ping(context.Context) error { return nil }

func (f *fakeDocs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.m)
}

// fakeBlobs is an in-memory BlobStore that records what happened to every writer.
type fakeBlobs struct {
	mu        sync.Mutex
	committed map[string][]byte
	aborted   map[string]bool
	created   int
	openNow   int // readers opened and not yet closed

	free      uint64
	freeSeq   []uint64 // when non-empty, successive FreeBytes results (the last one repeats)
	freeErr   error
	freeCalls int

	createErr error
	writeErr  error
	commitErr error
	openErr   error
	deleteErr error
	// commitGate, when set, makes Commit wait until it is closed.
	commitGate chan struct{}
}

func newFakeBlobs() *fakeBlobs {
	return &fakeBlobs{committed: map[string][]byte{}, aborted: map[string]bool{}, free: 1 << 40}
}

func (f *fakeBlobs) Create(_ context.Context, id string) (BlobWriter, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.created++
	return &fakeBlobWriter{store: f, id: id}, nil
}

func (f *fakeBlobs) Open(_ context.Context, id string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return nil, f.openErr
	}
	b, ok := f.committed[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	f.openNow++
	return &fakeBlobReader{Reader: bytes.NewReader(b), store: f}, nil
}

func (f *fakeBlobs) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.committed, id)
	return nil
}

func (f *fakeBlobs) FreeBytes() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freeCalls++
	if f.freeErr != nil {
		return 0, f.freeErr
	}
	if len(f.freeSeq) > 0 {
		v := f.freeSeq[0]
		if len(f.freeSeq) > 1 {
			f.freeSeq = f.freeSeq[1:]
		}
		return v, nil
	}
	return f.free, nil
}

// snapshot returns copies of the counters tests assert on.
func (f *fakeBlobs) snapshot() (committed, aborted, open int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.committed), len(f.aborted), f.openNow
}

func (f *fakeBlobs) blob(id string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.committed[id]
}

func (f *fakeBlobs) setBlob(id string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.committed[id] = b
}

type fakeBlobWriter struct {
	store *fakeBlobs
	id    string
	buf   bytes.Buffer
	done  bool
}

func (w *fakeBlobWriter) Write(p []byte) (int, error) {
	w.store.mu.Lock()
	err := w.store.writeErr
	w.store.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if w.done {
		return 0, errors.New("write after commit or abort")
	}
	return w.buf.Write(p)
}

func (w *fakeBlobWriter) Commit() error {
	w.store.mu.Lock()
	gate, err := w.store.commitGate, w.store.commitErr
	w.store.mu.Unlock()
	if gate != nil {
		<-gate
	}
	if err != nil {
		return err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	w.done = true
	w.store.committed[w.id] = bytes.Clone(w.buf.Bytes())
	return nil
}

func (w *fakeBlobWriter) Abort() error {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if _, ok := w.store.committed[w.id]; ok && w.done {
		return nil
	}
	w.done = true
	w.store.aborted[w.id] = true
	return nil
}

type fakeBlobReader struct {
	*bytes.Reader
	store  *fakeBlobs
	closed bool
}

func (r *fakeBlobReader) Close() error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.store.openNow--
	}
	return nil
}

// fakeSealer binds the stream to (dek, docID) with a 16-byte header and scrambles the bytes,
// so stored bytes differ from the zstd stream and a wrong key or swapped blob is detected.
type fakeSealer struct {
	sealErr     error
	openErr     error
	sealMetaErr error
	closeErr    error
}

const sealHeaderLen = 16

func sealTag(dek []byte, docID string) []byte {
	sum := sha256.Sum256(append(bytes.Clone(dek), docID...))
	return sum[:sealHeaderLen]
}

func (f *fakeSealer) SealWriter(dst io.Writer, dek []byte, docID string) (io.WriteCloser, error) {
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	return &sealWriter{dst: dst, tag: sealTag(dek, docID), closeErr: f.closeErr}, nil
}

type sealWriter struct {
	dst      io.Writer
	tag      []byte
	started  bool
	closeErr error
}

func (w *sealWriter) header() error {
	if w.started {
		return nil
	}
	w.started = true
	_, err := w.dst.Write(w.tag)
	return err
}

func (w *sealWriter) Write(p []byte) (int, error) {
	if err := w.header(); err != nil {
		return 0, err
	}
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0x5a
	}
	return w.dst.Write(out)
}

func (w *sealWriter) Close() error {
	if err := w.header(); err != nil {
		return err
	}
	return w.closeErr
}

func (f *fakeSealer) OpenReader(src io.Reader, dek []byte, docID string) (io.Reader, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return &openReader{src: src, tag: sealTag(dek, docID)}, nil
}

type openReader struct {
	src     io.Reader
	tag     []byte
	checked bool
}

func (r *openReader) Read(p []byte) (int, error) {
	if !r.checked {
		hdr := make([]byte, sealHeaderLen)
		if _, err := io.ReadFull(r.src, hdr); err != nil || !bytes.Equal(hdr, r.tag) {
			return 0, domain.ErrCorrupt
		}
		r.checked = true
	}
	n, err := r.src.Read(p)
	for i := range p[:n] {
		p[i] ^= 0x5a
	}
	return n, err
}

func (f *fakeSealer) SealMeta(dek []byte, docID string, meta domain.DocumentMeta) ([]byte, error) {
	if f.sealMetaErr != nil {
		return nil, f.sealMetaErr
	}
	js, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	return append(sealTag(dek, docID), js...), nil
}

// DedupKey is SHA-256(dek ‖ "dedup" ‖ sum): deterministic per user and content.
func (f *fakeSealer) DedupKey(dek, sum []byte) ([]byte, error) {
	h := sha256.New()
	h.Write(dek)
	h.Write([]byte("dedup"))
	h.Write(sum)
	return h.Sum(nil), nil
}

func (f *fakeSealer) OpenMeta(dek []byte, docID string, sealed []byte) (domain.DocumentMeta, error) {
	tag := sealTag(dek, docID)
	if !bytes.HasPrefix(sealed, tag) {
		return domain.DocumentMeta{}, domain.ErrCorrupt
	}
	var m domain.DocumentMeta
	if err := json.Unmarshal(sealed[len(tag):], &m); err != nil {
		return domain.DocumentMeta{}, domain.ErrCorrupt
	}
	return m, nil
}

// fakeCompressor uses the real klauspost zstd codec and compress/gzip.
type fakeCompressor struct {
	maxWindow uint64 // 0 = codec default
	writerErr error
	readerErr error
}

func (c *fakeCompressor) NewZstdWriter(dst io.Writer) (io.WriteCloser, error) {
	if c.writerErr != nil {
		return nil, c.writerErr
	}
	return zstd.NewWriter(dst, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest))
}

func (c *fakeCompressor) NewZstdReader(src io.Reader) (io.ReadCloser, error) {
	if c.readerErr != nil {
		return nil, c.readerErr
	}
	opts := []zstd.DOption{zstd.WithDecoderConcurrency(1)}
	if c.maxWindow > 0 {
		opts = append(opts, zstd.WithDecoderMaxWindow(c.maxWindow))
	}
	d, err := zstd.NewReader(src, opts...)
	if err != nil {
		return nil, err
	}
	return d.IOReadCloser(), nil
}

func (c *fakeCompressor) NewGzipReader(src io.Reader) (io.ReadCloser, error) {
	return gzip.NewReader(src)
}
