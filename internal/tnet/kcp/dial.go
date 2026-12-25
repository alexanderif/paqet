package kcp

import (
	"fmt"
	"net"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/prefix"
	"paqet/internal/socket"
	"paqet/internal/tnet"
)

func Dial(addr *net.UDPAddr, cfg *conf.KCP, netCfg conf.Network, prefixCfg conf.Prefix) (tnet.Conn, error) {
	nCfg := netCfg
	packetConn, err := socket.New(&nCfg)
	if err != nil {
		return nil, fmt.Errorf("kcp: failed to create packetconn: %w", err)
	}

	// The prefix must be the first payload of the flow: send it from this
	// connection's own source port before KCP emits anything. Every
	// connection (and every reconnect, which dials again) gets its own.
	if prefixCfg.Enabled {
		for i := range prefixCfg.Copies {
			hello, err := prefix.ClientHello(prefixCfg.SNI)
			if err != nil {
				packetConn.Close()
				return nil, fmt.Errorf("kcp: failed to build prefix: %w", err)
			}
			if err := packetConn.SendPrefix(hello, addr); err != nil {
				packetConn.Close()
				return nil, fmt.Errorf("kcp: failed to send prefix: %w", err)
			}
			flog.Infof("prefix %d/%d sent src_port=%d sni=%s bytes=%d",
				i+1, prefixCfg.Copies, packetConn.SrcPort(), prefixCfg.SNI, len(hello))
		}
	}

	conn, err := kcp.NewConn(addr.String(), cfg.Block, cfg.Dshard, cfg.Pshard, packetConn)
	if err != nil {
		packetConn.Close()
		return nil, fmt.Errorf("kcp: failed to dial connection: %w", err)
	}
	aplConf(conn, cfg)

	sess, err := smux.Client(conn, smuxConf(cfg))
	if err != nil {
		conn.Close()
		packetConn.Close()
		return nil, fmt.Errorf("kcp: failed to create smux session: %w", err)
	}

	return &Conn{packetConn, conn, sess}, nil
}
