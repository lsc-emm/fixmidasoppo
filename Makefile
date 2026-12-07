obj-m += midas_fix.o

KDIR ?= /path/to/gki/kernel/out/android12-5.10/common
PWD := $(shell pwd)

# GKI 5.10 默认 -Werror，抑制少量必要的警告
ccflags-y += -Wno-unused-parameter
ccflags-y += -Wno-declaration-after-statement
ccflags-y += -Wno-unused-function

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
