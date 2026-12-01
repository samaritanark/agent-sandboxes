//go:build !unix

package historysync

// oNoFollow: os.Root keeps every open inside the store on this platform.
const oNoFollow = 0
