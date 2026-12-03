package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestDiscoverSSHCollectsReadOnlyInventoryWithVerifiedHostKey(t *testing.T) {
	outputs := map[string]string{
		"hostname":                  "bricklayer-test\n",
		"uname -s":                  "Linux\n",
		"uname -r":                  "6.8.0-test\n",
		"uname -m":                  "x86_64\n",
		"cat /etc/machine-id":       "machine-123\n",
		"cat /etc/os-release":       "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n",
		"getconf _NPROCESSORS_ONLN": "4\n",
		"awk '/^MemTotal:/ {print $2}' /proc/meminfo": "8192\n",
		"sshd -T": "passwordauthentication no\npermitrootlogin no\n",
	}
	address, port, knownHostKey, commands := startSSHDiscoveryTestServer(t, outputs)
	result, err := discoverSSH(context.Background(), sshDiscoveryInput{
		Address: address, Port: port, Username: "discovery", Password: "fixture-password",
		KnownHostKey: knownHostKey,
	})
	if err != nil {
		t.Fatalf("SSH discovery failed: %v", err)
	}
	if result.Hostname != "bricklayer-test" || result.MachineID != "machine-123" ||
		result.OperatingSystem != "Ubuntu" || result.OSVersion != "24.04" ||
		result.Kernel != "6.8.0-test" || result.Architecture != "x86_64" {
		t.Fatalf("unexpected normalized host information: %#v", result)
	}
	observations := make(map[string]interface{}, len(result.Observations))
	for _, observation := range result.Observations {
		observations[observation.Key] = observation.Value
	}
	if observations["PasswordAuthentication"] != "no" || observations["PermitRootLogin"] != "no" ||
		observations["cpu_cores"] != 4 || observations["memory_kb"] != uint64(8192) {
		t.Fatalf("expected SSH security and hardware observations, got %#v", observations)
	}

	gotCommands := commands()
	sort.Strings(gotCommands)
	expectedCommands := make([]string, 0, len(outputs))
	for command := range outputs {
		expectedCommands = append(expectedCommands, command)
	}
	sort.Strings(expectedCommands)
	if !reflect.DeepEqual(gotCommands, expectedCommands) {
		t.Fatalf("discovery ran unexpected commands: got %q, want %q", gotCommands, expectedCommands)
	}
}

func TestDiscoverSSHRejectsUnverifiedHostKey(t *testing.T) {
	address, port, _, _ := startSSHDiscoveryTestServer(t, map[string]string{
		"hostname": "bricklayer-test\n",
	})
	otherKey, err := newSSHTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	result, err := discoverSSH(context.Background(), sshDiscoveryInput{
		Address: address, Port: port, Username: "discovery", Password: "fixture-password",
		KnownHostKey: string(ssh.MarshalAuthorizedKey(otherKey.PublicKey())),
	})
	if err == nil {
		t.Fatal("discovery must reject a host that does not match the supplied host key")
	}
	if result.Hostname != "" {
		t.Fatalf("unverified host data must not be returned: %#v", result)
	}
}

func TestDiscoverSSHRequiresExactlyOneCredential(t *testing.T) {
	for _, input := range []sshDiscoveryInput{
		{Address: "127.0.0.1", Username: "discovery"},
		{Address: "127.0.0.1", Username: "discovery", Password: "password", PrivateKey: "key"},
	} {
		if _, err := discoverSSH(context.Background(), input); err == nil {
			t.Errorf("expected credential validation failure for %#v", input)
		}
	}
}

func TestDiscoverSSHRejectsNonLinuxHosts(t *testing.T) {
	address, port, knownHostKey, _ := startSSHDiscoveryTestServer(t, map[string]string{
		"hostname": "non-linux-host\n",
		"uname -s": "Darwin\n",
	})
	_, err := discoverSSH(context.Background(), sshDiscoveryInput{
		Address: address, Port: port, Username: "discovery", Password: "fixture-password",
		KnownHostKey: knownHostKey,
	})
	if err == nil || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("expected non-Linux host rejection, got %v", err)
	}
}

func TestBoundedBufferCapsOutput(t *testing.T) {
	buffer := &boundedBuffer{limit: 5}
	if n, err := buffer.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("unexpected first write result: n=%d err=%v", n, err)
	}
	if n, err := buffer.Write([]byte("567")); err != nil || n != 3 {
		t.Fatalf("unexpected overflow write result: n=%d err=%v", n, err)
	}
	if string(buffer.data) != "12345" || !buffer.overflow {
		t.Fatalf("buffer did not cap output: data=%q overflow=%t", buffer.data, buffer.overflow)
	}
}

func startSSHDiscoveryTestServer(t *testing.T, outputs map[string]string) (string, int, string, func() []string) {
	t.Helper()
	signer, err := newSSHTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var mu sync.Mutex
	commands := make([]string, 0, len(outputs))
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() != "discovery" || string(password) != "fixture-password" {
				return nil, fmt.Errorf("invalid test credentials")
			}
			return nil, nil
		},
	}
	config.AddHostKey(signer)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				_, channels, requests, handshakeErr := ssh.NewServerConn(conn, config)
				if handshakeErr != nil {
					_ = conn.Close()
					return
				}
				go ssh.DiscardRequests(requests)
				for newChannel := range channels {
					if newChannel.ChannelType() != "session" {
						_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel")
						continue
					}
					channel, channelRequests, channelErr := newChannel.Accept()
					if channelErr != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						for request := range requests {
							if request.Type != "exec" {
								_ = request.Reply(false, nil)
								continue
							}
							var payload struct {
								Command string
							}
							if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
								_ = request.Reply(false, nil)
								continue
							}
							mu.Lock()
							commands = append(commands, payload.Command)
							output, exists := outputs[payload.Command]
							mu.Unlock()
							_ = request.Reply(true, nil)
							status := uint32(0)
							if !exists {
								status = 127
							} else {
								_, _ = channel.Write([]byte(output))
							}
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							_ = channel.Close()
							return
						}
					}(channel, channelRequests)
				}
				_ = conn.Close()
			}(conn)
		}
	}()

	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, port, string(ssh.MarshalAuthorizedKey(signer.PublicKey())), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), commands...)
	}
}

func newSSHTestSigner() (ssh.Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

func TestSSHDiscoveryErrorDoesNotExposeSubmittedCredential(t *testing.T) {
	address, port, knownHostKey, _ := startSSHDiscoveryTestServer(t, map[string]string{})
	_, err := discoverSSH(context.Background(), sshDiscoveryInput{
		Address: address, Port: port, Username: "discovery", Password: "never-log-this-secret",
		KnownHostKey: knownHostKey,
	})
	if err == nil {
		t.Fatal("expected unavailable remote command to fail")
	}
	if strings.Contains(err.Error(), "never-log-this-secret") {
		t.Fatal("discovery errors must not contain submitted credentials")
	}
}
