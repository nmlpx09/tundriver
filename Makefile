KVER ?= $(shell uname -r)
KDIR := /lib/modules/$(KVER)/build
PWD := $(shell pwd)
DESTDIR ?=

obj-m += tnet.o

tnet-y := main.o sock/impl.o crypt/impl.o ips/impl.o

ccflags-y += -I$(src)
ccflags-y += -DCRYPT_USE_SIMD

ifdef SERVER
ccflags-y += -DSERVER
endif

client:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

server:
	$(MAKE) SERVER=1 -C $(KDIR) M=$(PWD) modules

install_module:
	$(MAKE) -C $(KDIR) M=$(PWD) CONFIG_MODULE_COMPRESS_ALL= CONFIG_MODULE_SIG_ALL= modules_install
	depmod -a $(KVER)

install_client:
	install -D -m 0755 client.sh $(DESTDIR)/usr/bin/tun

install_server:
	install -D -m 0755 server.sh $(DESTDIR)/usr/bin/tun

install_service:
	install -D -m 0644 tunnel.service $(DESTDIR)/etc/systemd/system/tunnel.service

install_modprobe:
	install -d -m 0755 $(DESTDIR)/etc/modprobe.d
	install -D -m 0600 tnet.conf $(DESTDIR)/etc/modprobe.d/tnet.conf

uninstall:
	rm -f $(DESTDIR)/usr/bin/tun
	rm -f $(DESTDIR)/etc/systemd/system/tunnel.service
	rm -f $(DESTDIR)/etc/modprobe.d/tnet.conf
	rm -f $(DESTDIR)/lib/modules/$(KVER)/extra/tnet.ko
	depmod -a $(KVER)

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: client server install_client install_server install_service install_modprobe install_module uninstall clean
