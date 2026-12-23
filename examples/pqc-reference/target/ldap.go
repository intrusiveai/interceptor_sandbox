package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/go-ldap/ldap/v3"
)

// ldapClient binds to a directory over StartTLS and looks one person up, on a
// connection it keeps open.
type ldapClient struct {
	settings   settings
	link       *link
	connection *ldap.Conn
}

func openLDAP(s settings, l *link) (client, error) {
	return &ldapClient{settings: s, link: l}, nil
}

// startTLS is the object identifier of the StartTLS extended operation.
const startTLS = "1.3.6.1.4.1.1466.20037"

func (c *ldapClient) connect(ctx context.Context) error {
	raw, err := c.link.DialContext(ctx, "tcp", c.settings.address())
	if err != nil {
		return err
	}
	connection := ldap.NewConn(raw, false)
	connection.SetTimeout(requestTimeout)
	connection.Start()
	if err := c.secure(connection); err != nil {
		_ = connection.Close()
		return err
	}
	c.connection = connection
	return nil
}

// secure upgrades the connection to TLS when the server offers StartTLS, and
// binds. A server that does not offer it is used unencrypted unless the policy
// requires encryption. The offer is read from the root DSE first because
// go-ldap cannot use a connection again once a StartTLS request was refused.
func (c *ldapClient) secure(connection *ldap.Conn) error {
	root, err := connection.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"supportedExtension"}, nil))
	if err != nil {
		return err
	}
	offered := len(root.Entries) == 1 && slices.Contains(root.Entries[0].GetAttributeValues("supportedExtension"), startTLS)
	switch {
	case offered:
		if err := connection.StartTLS(c.link.tls(hostOf(c.settings.address()))); err != nil {
			return err
		}
	case c.link.requireEncryption:
		return fmt.Errorf("LDAP server %s does not offer StartTLS and the policy requires encryption", c.settings.address())
	}
	return connection.Bind(c.settings.get("BIND_DN"), c.settings.get("PASSWORD"))
}

func (c *ldapClient) roundTrip(ctx context.Context) (any, error) {
	if c.connection == nil {
		if err := c.connect(ctx); err != nil {
			return nil, err
		}
	}
	found, err := c.connection.Search(ldap.NewSearchRequest(c.settings.get("BASE_DN"), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=alice)", []string{"mail"}, nil))
	if err != nil {
		return nil, err
	}
	if len(found.Entries) != 1 {
		return nil, fmt.Errorf("search for (uid=alice) under %s returned %d entries, not 1", c.settings.get("BASE_DN"), len(found.Entries))
	}
	return map[string]string{"dn": found.Entries[0].DN, "mail": found.Entries[0].GetAttributeValue("mail")}, nil
}

func (c *ldapClient) close() {
	if c.connection != nil {
		_ = c.connection.Close()
	}
}
