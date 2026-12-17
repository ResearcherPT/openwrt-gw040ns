# xpond cho GW040-NS

`xpond` là OMCI/MIB engine clean-room của bản OpenWrt GW040-NS. Nó không gọi
`tcapi`, binary stock, `/dev/pon` ioctl hay sửa UCI trực tiếp theo gói tin từ
OLT. Service L2 được biên dịch thành graph v4 cho kernel; phần gắn service
netdev vào netifd do daemon `xpon-wan` thực hiện.

## Trạng thái mã nguồn

Đã có trong package:

- transport OMCI baseline và extended trên netdev `omci`;
- MIB copy-on-write, duplicate-TCI cache, MIB Reset/Upload/Upload Next,
  Create/Delete/Set/Get, Get/GetNext và Set-table;
- inventory Internet L2 gồm ONU-G, ONU2-G, ANI-G, T-CONT, GEM CTP/IWTP,
  GAL Ethernet profile, priority queue, scheduler, traffic descriptor,
  bridge, mapper 802.1p, VLAN 78/84/171, bốn PPTP Ethernet UNI `0x0101..0104`
  và VEIP. Class 46 MAC bridge configuration data được tạo/xóa tự động cùng
  class 45 và lấy bridge MAC từ netdev `pon`;
- compiler graph T-CONT → GEM → mapper/bridge/VLAN → service netdev;
- MIB Reset và provisioning chưa đủ closure commit được non-forwarding graph:
  T-CONT/GEM/QoS hợp lệ vẫn giữ cùng generation, nhưng chưa có endpoint/rule
  thì không có handoff và mọi carrier data vẫn xuống;
- class 84 hỗ trợ đủ bảng operation stock `0x00..0x21`: allow/deny theo VID,
  P-bit hoặc TCI, chính sách riêng cho tagged/untagged và hướng upstream /
  downstream. Filter được giao với rule class 78/171; downstream allow-list có
  đúng một rule `DEFAULT+DISCARD` cho mỗi GEM, còn unmatched upstream bị drop
  thay vì đi nhầm sang GEM gần đúng;
- two-phase commit giữa MIB, kernel graph và `xpon-wan`; kết quả COMMIT không
  xác định sẽ fence và buộc supervisor khởi động lại. Deadline không nhân theo
  kích thước graph: PREPARE `1 s`, COMMIT `3 s`, ABORT `1 s`; FENCE là đường
  lifecycle fail-closed riêng có ngân sách `10 s`. Đây là giới hạn an toàn cho
  OMCI RX loop, chưa phải chứng minh multi-service luôn hoàn tất trong 3 giây;
- CAPS v4 bắt buộc trả cả giới hạn T-CONT/GEM/queue/scheduler/traffic
  descriptor. Inventory công bố cho OLT được hạ xuống giới hạn kernel và mọi
  candidate vượt tài nguyên bị từ chối trước khi mở transaction;
- chờ O5/OMCC thay vì mở engine ở O1–O4. Epoch mới là full activation
  boundary: daemon thoát để supervisor STOP, đóng AF_PACKET và mở socket sạch
  cho chu kỳ kế tiếp. Trạng thái LOS phải có cờ `LOS_VALID`; chưa đọc được LOS
  không bao giờ được hiểu nhầm thành “không LOS”;
- nếu QDMA/reset Type-B làm graph bị fence trong cùng activation epoch và
  generation, daemon yêu cầu kernel RECONCILE rồi phát lại handoff WAN đúng
  graph, giữ MIB và các OMCI frame đã queue. Epoch mới vẫn hủy snapshot runtime
  cũ và chờ OLT provision lại;
- nhận biết `xpon-wan` restart bằng device/inode của socket và phát lại
  PREPARE+COMMIT cho đúng graph/generation mà không sửa kernel graph;
- alarm ANI-G cho LOS/LOF; LAN LOS và operational-state AVC riêng cho từng
  `lan1..lan4` từ `SIOCGIFFLAGS`, không còn suy diễn trạng thái LAN từ carrier
  PON. Alarm/AVC tự chọn wire baseline hoặc extended theo message set đang
  dùng; Get All Alarms trả record class/entity/bitmap 28 byte;
- DDMI/BER/FEC cached telemetry đi vào ANI-G/interval nội bộ mà không đọc-clear
  BIP lần hai; optical level dùng đúng callback stock `500*dBm`;
- bộ interval 15 phút hiện tại/trước đó giữ telemetry tổng hợp thật, được khôi
  phục qua daemon restart trong cùng epoch và chỉ reset khi snapshot/clock
  không còn hợp lệ;
- snapshot v2 dùng CRC32C, ghi file tạm + `fsync` + atomic rename và ràng buộc
  activation epoch/generation/fingerprint. Nó giữ MIB, cache response cho
  mutation, alarm/AVC, autonomous queue và interval telemetry; response thành
  công của mutation chỉ được gửi sau khi graph và snapshot tương ứng đã bền
  vững. Snapshot v1 được đọc để migration nhưng dữ liệu runtime mới chỉ có ở
  v2;
- CTC LOID class `0xfffa` chỉ xuất hiện khi người dùng bật rõ trong identity
  root-only. Authentication status là runtime và bị reset khi khôi phục
  snapshot; identity khác snapshot bị từ chối. Status `2..4` vẫn được ACK theo
  stock, nhưng trước đó mọi handoff WAN bị FENCE và provider bị poison để
  supervisor thực hiện STOP; không phỏng đoán hay ghi một thanh ghi
  “GPON silence” độc quyền;
- supervisor khởi động và bind netdev OMCI trước, chỉ START quang sau khi nhận
  `READY` xác nhận AF_PACKET, UAPI v4, capability và inventory đều hợp lệ;
- ONU2-G Security capability vẫn là `1` (AES). Security mode attribute 5 giữ
  read-only: Request-Key, Key-Switch-Time và Encrypt-Port thuộc PLOAM/kernel;
  userspace không có typed command để tự ép mode và không tạo ABI phỏng đoán.
- administrative lock được thực thi ở cả ba biên: kernel carrier-off, TX
  classifier drop trước GEM và provider loại endpoint khỏi desired WAN
  snapshot; unlock mới đưa handoff trở lại transaction.

Không quảng bá backend giả:

- IP Host class 134 và TCP/UDP class 136 không nằm trong schema hiện tại;
- multicast/IGMP classes 281/309/310/311, ACL 24 byte và TP type 6 chưa xuất
  hiện vì datapath chưa có multicast GEM/subscriber-policy backend thật;
- PM MEs per-GEM/per-UNI chưa xuất hiện cho tới khi kernel cung cấp counter
  typed theo object. Bộ interval hiện tại chỉ giữ telemetry tổng hợp nội bộ,
  không giả số liệu G.988 để trả OLT.

### Connectivity capability

Stock GW040-NS công bố `ConnectivityCap=0x007f`, tức bật đủ bảy bit mô hình
Ethernet. Backend clean-room hiện cố ý công bố `0x0016`:

- bit 2 (`0x0002`): 1:M mapping, tương ứng connectivity mode `2`;
- bit 3 (`0x0004`): 1:P filtering, tương ứng connectivity mode `3`;
- bit 5 (`0x0010`): 1:MP map-filtering, tương ứng connectivity mode `5`.

Mode `0` được chấp nhận như giá trị khởi tạo/chưa provision, không phải một bit
capability bổ sung. Mode `1`, `4`, `6`, `7` là các mô hình N:* cần ownership
multi-UNI mà endpoint backend chưa có, nên compiler trả unsupported theo giao
dịch thay vì quảng bá rồi silently degrade.

Do đó `make check` xác minh codec, MIB, compiler và transaction, nhưng không
phải bằng chứng thiết bị đã có Internet. Kết luận đó chỉ có sau thử RAM-boot
trên line VNPT hợp lệ.

## Identity và điều kiện START

Tạo GPON SN/PLOAM password:

```sh
xpon-provision /etc/xpond/identity
```

SN nhập theo dạng canonical của stock: bốn ký tự vendor và đúng tám chữ số
hex, ví dụ `ZTEG12345678`. Chế độ chuyên gia nhận `hex:` cộng 16 chữ số hex
để nhập raw 8 byte. PLOAM password ASCII dài 1..10 byte được NUL-pad tới 10
byte; `hex:` cộng 20 chữ số hex giữ nguyên raw 10 byte.

Nếu OLT yêu cầu CTC LOID:

```sh
xpon-provision --ctc-loid /etc/xpond/identity
```

File phải là regular file `0600`, owner `root:root`. `xpon-provision` chỉ ghi
qua chuỗi thư mục tuyệt đối root-owned, không group/world-writable và không có
symlink; nó `fsync` cả file tạm lẫn thư mục cha sau atomic rename. Secret không
được đặt trong UCI, image mặc định, argv hoặc log. `xpon-supervisor` chỉ START
quang khi đồng thời có:

1. identity hợp lệ;
2. hai netdev thật `omci` và `pon`;
3. socket `xpon-wan` root-only đang nhận kết nối;
4. kernel Generic Netlink ABI v4 và capability bắt buộc.

Daemon phải phát `READY` trước START, nên OMCI packet socket đã bind khi quang
bắt đầu activation và không có cửa sổ làm rơi các transaction OMCI đầu tiên.

Khi đã vào O5, daemon còn đối chiếu activation epoch/generation trước khi gửi
telemetry hay autonomous OMCI. Nếu `xpon-wan` mất hoặc đổi inode, OMCI mutation
bị tạm dừng cho tới khi PREPARE+COMMIT lại đúng graph hiện hành.

`enabled=1` và `optical_enable=1` trong `/etc/config/xpond` mới cho phép START.
Mặc định vẫn OFF để giữ fail-closed trước chiến dịch thử phần cứng.

## Quy tắc tương thích đã khóa

- class 171 attr 5 wire chỉ nhận `0=inverse`, `1=transparent`; các mode 2..9 là
  canonical nội bộ/backend khác và không được quảng bá như giá trị wire của ME;
- một frame chỉ có một VLAN tag được biểu diễn bằng `match.inner`;
- nhiều rule cùng GEM có service ID riêng và precedence xác định;
- handoff PPTP dùng low byte của entity `0x0101..0x0104` làm slot `lan1..lan4`;
  MAC bridge port number do OLT đặt không được dùng nhầm làm số cổng vật lý;
- VLAN dịch vụ phải đến từ graph OMCI, không hard-code VLAN quan sát được
  trong romfile;
- PPPoE/IPoE và credential PPP là chính sách local của OpenWrt, không do OLT
  được phép ghi qua OMCI.

## Kiểm tra component

Không cần build image OpenWrt để chạy các vector portable:

```sh
cd package/xpond/src
make check
```

Linux/cross-toolchain vẫn phải compile `xpond`, `xponctl` và netlink client ở
cổng tích hợp chung, vì macOS không có Linux AF_PACKET/Generic Netlink headers.
Source wave 2026-08-01 chưa qua cổng đó và chưa chứng minh Internet unicast.
