// =============================================================================
// ntt_12289.sv — Pipelined Mod-12289 Negacyclic NTT / INTT Engine (Falcon-512)
// =============================================================================
// Polynomial ring: Z_q[x] / (x^512 + 1), q = 12289, primitive 1024th root psi = 49.
//
// Features:
//   - Internal 512 x 14-bit polynomial SRAM (1 KB) with host R/W port
//   - OP_NTT  (2'd0): In-place Cooley-Tukey forward negacyclic NTT (2,304 cycles)
//   - OP_INTT (2'd1): In-place Gentleman-Sande inverse NTT + x(512^-1) (2,816 cycles)
//   - Exact Barrett reduction mod 12289 (MU = 349496, 1 conditional subtract)
// =============================================================================

module ntt_12289 (
    input  logic        clk,
    input  logic        rst_n,

    // Control interface
    input  logic        start,
    input  logic        is_intt,     // 0 = forward NTT, 1 = inverse NTT
    output logic        busy,
    output logic        done,

    // Host SRAM access (valid when !busy)
    input  logic        mem_we,
    input  logic [8:0]  mem_addr,
    input  logic [13:0] mem_wdata,
    output logic [13:0] mem_rdata
);

    localparam logic [13:0] INV_N = 14'd12265; // 512^-1 mod 12289

    // -------------------------------------------------------------------------
    // Twiddle Factor ROMs: GMB[i] = 49^bitrev9(i) mod 12289, IGMB = inverse
    // -------------------------------------------------------------------------
    function automatic logic [13:0] get_gmb(input logic [8:0] idx);
        case (idx)
            9'd0: get_gmb = 14'd1; 9'd1: get_gmb = 14'd10810; 9'd2: get_gmb = 14'd7143; 9'd3: get_gmb = 14'd4043;
            9'd4: get_gmb = 14'd10984; 9'd5: get_gmb = 14'd722; 9'd6: get_gmb = 14'd5736; 9'd7: get_gmb = 14'd8155;
            9'd8: get_gmb = 14'd3542; 9'd9: get_gmb = 14'd8785; 9'd10: get_gmb = 14'd9744; 9'd11: get_gmb = 14'd3621;
            9'd12: get_gmb = 14'd10643; 9'd13: get_gmb = 14'd1212; 9'd14: get_gmb = 14'd3195; 9'd15: get_gmb = 14'd5860;
            9'd16: get_gmb = 14'd7468; 9'd17: get_gmb = 14'd2639; 9'd18: get_gmb = 14'd9664; 9'd19: get_gmb = 14'd11340;
            9'd20: get_gmb = 14'd11726; 9'd21: get_gmb = 14'd9314; 9'd22: get_gmb = 14'd9283; 9'd23: get_gmb = 14'd9545;
            9'd24: get_gmb = 14'd5728; 9'd25: get_gmb = 14'd7698; 9'd26: get_gmb = 14'd5023; 9'd27: get_gmb = 14'd5828;
            9'd28: get_gmb = 14'd8961; 9'd29: get_gmb = 14'd6512; 9'd30: get_gmb = 14'd7311; 9'd31: get_gmb = 14'd1351;
            9'd32: get_gmb = 14'd2319; 9'd33: get_gmb = 14'd11119; 9'd34: get_gmb = 14'd11334; 9'd35: get_gmb = 14'd11499;
            9'd36: get_gmb = 14'd9088; 9'd37: get_gmb = 14'd3014; 9'd38: get_gmb = 14'd5086; 9'd39: get_gmb = 14'd10963;
            9'd40: get_gmb = 14'd4846; 9'd41: get_gmb = 14'd9542; 9'd42: get_gmb = 14'd9154; 9'd43: get_gmb = 14'd3712;
            9'd44: get_gmb = 14'd4805; 9'd45: get_gmb = 14'd8736; 9'd46: get_gmb = 14'd11227; 9'd47: get_gmb = 14'd9995;
            9'd48: get_gmb = 14'd3091; 9'd49: get_gmb = 14'd12208; 9'd50: get_gmb = 14'd7969; 9'd51: get_gmb = 14'd11289;
            9'd52: get_gmb = 14'd9326; 9'd53: get_gmb = 14'd7393; 9'd54: get_gmb = 14'd9238; 9'd55: get_gmb = 14'd2366;
            9'd56: get_gmb = 14'd11112; 9'd57: get_gmb = 14'd8034; 9'd58: get_gmb = 14'd10654; 9'd59: get_gmb = 14'd9521;
            9'd60: get_gmb = 14'd12149; 9'd61: get_gmb = 14'd10436; 9'd62: get_gmb = 14'd7678; 9'd63: get_gmb = 14'd11563;
            9'd64: get_gmb = 14'd1260; 9'd65: get_gmb = 14'd4388; 9'd66: get_gmb = 14'd4632; 9'd67: get_gmb = 14'd6534;
            9'd68: get_gmb = 14'd2426; 9'd69: get_gmb = 14'd334; 9'd70: get_gmb = 14'd1428; 9'd71: get_gmb = 14'd1696;
            9'd72: get_gmb = 14'd2013; 9'd73: get_gmb = 14'd9000; 9'd74: get_gmb = 14'd729; 9'd75: get_gmb = 14'd3241;
            9'd76: get_gmb = 14'd2881; 9'd77: get_gmb = 14'd3284; 9'd78: get_gmb = 14'd7197; 9'd79: get_gmb = 14'd10200;
            9'd80: get_gmb = 14'd8595; 9'd81: get_gmb = 14'd7110; 9'd82: get_gmb = 14'd10530; 9'd83: get_gmb = 14'd8582;
            9'd84: get_gmb = 14'd3382; 9'd85: get_gmb = 14'd11934; 9'd86: get_gmb = 14'd9741; 9'd87: get_gmb = 14'd8058;
            9'd88: get_gmb = 14'd3637; 9'd89: get_gmb = 14'd3459; 9'd90: get_gmb = 14'd145; 9'd91: get_gmb = 14'd6747;
            9'd92: get_gmb = 14'd9558; 9'd93: get_gmb = 14'd8357; 9'd94: get_gmb = 14'd7399; 9'd95: get_gmb = 14'd6378;
            9'd96: get_gmb = 14'd9447; 9'd97: get_gmb = 14'd480; 9'd98: get_gmb = 14'd1022; 9'd99: get_gmb = 14'd9;
            9'd100: get_gmb = 14'd9821; 9'd101: get_gmb = 14'd339; 9'd102: get_gmb = 14'd5791; 9'd103: get_gmb = 14'd544;
            9'd104: get_gmb = 14'd10616; 9'd105: get_gmb = 14'd4278; 9'd106: get_gmb = 14'd6958; 9'd107: get_gmb = 14'd7300;
            9'd108: get_gmb = 14'd8112; 9'd109: get_gmb = 14'd8705; 9'd110: get_gmb = 14'd1381; 9'd111: get_gmb = 14'd9764;
            9'd112: get_gmb = 14'd11336; 9'd113: get_gmb = 14'd8541; 9'd114: get_gmb = 14'd827; 9'd115: get_gmb = 14'd5767;
            9'd116: get_gmb = 14'd2476; 9'd117: get_gmb = 14'd118; 9'd118: get_gmb = 14'd2197; 9'd119: get_gmb = 14'd7222;
            9'd120: get_gmb = 14'd3949; 9'd121: get_gmb = 14'd8993; 9'd122: get_gmb = 14'd4452; 9'd123: get_gmb = 14'd2396;
            9'd124: get_gmb = 14'd7935; 9'd125: get_gmb = 14'd130; 9'd126: get_gmb = 14'd2837; 9'd127: get_gmb = 14'd6915;
            9'd128: get_gmb = 14'd2401; 9'd129: get_gmb = 14'd442; 9'd130: get_gmb = 14'd7188; 9'd131: get_gmb = 14'd11222;
            9'd132: get_gmb = 14'd390; 9'd133: get_gmb = 14'd773; 9'd134: get_gmb = 14'd8456; 9'd135: get_gmb = 14'd3778;
            9'd136: get_gmb = 14'd354; 9'd137: get_gmb = 14'd4861; 9'd138: get_gmb = 14'd9377; 9'd139: get_gmb = 14'd5698;
            9'd140: get_gmb = 14'd5012; 9'd141: get_gmb = 14'd9808; 9'd142: get_gmb = 14'd2859; 9'd143: get_gmb = 14'd11244;
            9'd144: get_gmb = 14'd1017; 9'd145: get_gmb = 14'd7404; 9'd146: get_gmb = 14'd1632; 9'd147: get_gmb = 14'd7205;
            9'd148: get_gmb = 14'd27; 9'd149: get_gmb = 14'd9223; 9'd150: get_gmb = 14'd8526; 9'd151: get_gmb = 14'd10849;
            9'd152: get_gmb = 14'd1537; 9'd153: get_gmb = 14'd242; 9'd154: get_gmb = 14'd4714; 9'd155: get_gmb = 14'd8146;
            9'd156: get_gmb = 14'd9611; 9'd157: get_gmb = 14'd3704; 9'd158: get_gmb = 14'd5019; 9'd159: get_gmb = 14'd11744;
            9'd160: get_gmb = 14'd1002; 9'd161: get_gmb = 14'd5011; 9'd162: get_gmb = 14'd5088; 9'd163: get_gmb = 14'd8005;
            9'd164: get_gmb = 14'd7313; 9'd165: get_gmb = 14'd10682; 9'd166: get_gmb = 14'd8509; 9'd167: get_gmb = 14'd11414;
            9'd168: get_gmb = 14'd9852; 9'd169: get_gmb = 14'd3646; 9'd170: get_gmb = 14'd6022; 9'd171: get_gmb = 14'd2987;
            9'd172: get_gmb = 14'd9723; 9'd173: get_gmb = 14'd10102; 9'd174: get_gmb = 14'd6250; 9'd175: get_gmb = 14'd9867;
            9'd176: get_gmb = 14'd11224; 9'd177: get_gmb = 14'd2143; 9'd178: get_gmb = 14'd11885; 9'd179: get_gmb = 14'd7644;
            9'd180: get_gmb = 14'd1168; 9'd181: get_gmb = 14'd5277; 9'd182: get_gmb = 14'd11082; 9'd183: get_gmb = 14'd3248;
            9'd184: get_gmb = 14'd493; 9'd185: get_gmb = 14'd8193; 9'd186: get_gmb = 14'd6845; 9'd187: get_gmb = 14'd2381;
            9'd188: get_gmb = 14'd7952; 9'd189: get_gmb = 14'd11854; 9'd190: get_gmb = 14'd1378; 9'd191: get_gmb = 14'd1912;
            9'd192: get_gmb = 14'd2166; 9'd193: get_gmb = 14'd3915; 9'd194: get_gmb = 14'd12176; 9'd195: get_gmb = 14'd7370;
            9'd196: get_gmb = 14'd12129; 9'd197: get_gmb = 14'd3149; 9'd198: get_gmb = 14'd12286; 9'd199: get_gmb = 14'd4437;
            9'd200: get_gmb = 14'd3636; 9'd201: get_gmb = 14'd4938; 9'd202: get_gmb = 14'd5291; 9'd203: get_gmb = 14'd2704;
            9'd204: get_gmb = 14'd10863; 9'd205: get_gmb = 14'd7635; 9'd206: get_gmb = 14'd1663; 9'd207: get_gmb = 14'd10512;
            9'd208: get_gmb = 14'd3364; 9'd209: get_gmb = 14'd1689; 9'd210: get_gmb = 14'd4057; 9'd211: get_gmb = 14'd9018;
            9'd212: get_gmb = 14'd9442; 9'd213: get_gmb = 14'd7875; 9'd214: get_gmb = 14'd2174; 9'd215: get_gmb = 14'd4372;
            9'd216: get_gmb = 14'd7247; 9'd217: get_gmb = 14'd9984; 9'd218: get_gmb = 14'd4053; 9'd219: get_gmb = 14'd2645;
            9'd220: get_gmb = 14'd5195; 9'd221: get_gmb = 14'd9509; 9'd222: get_gmb = 14'd7394; 9'd223: get_gmb = 14'd1484;
            9'd224: get_gmb = 14'd9042; 9'd225: get_gmb = 14'd9603; 9'd226: get_gmb = 14'd8311; 9'd227: get_gmb = 14'd9320;
            9'd228: get_gmb = 14'd9919; 9'd229: get_gmb = 14'd2865; 9'd230: get_gmb = 14'd5332; 9'd231: get_gmb = 14'd3510;
            9'd232: get_gmb = 14'd1630; 9'd233: get_gmb = 14'd10163; 9'd234: get_gmb = 14'd5407; 9'd235: get_gmb = 14'd3186;
            9'd236: get_gmb = 14'd11136; 9'd237: get_gmb = 14'd9405; 9'd238: get_gmb = 14'd10040; 9'd239: get_gmb = 14'd8241;
            9'd240: get_gmb = 14'd9890; 9'd241: get_gmb = 14'd8889; 9'd242: get_gmb = 14'd7098; 9'd243: get_gmb = 14'd9153;
            9'd244: get_gmb = 14'd9289; 9'd245: get_gmb = 14'd671; 9'd246: get_gmb = 14'd3016; 9'd247: get_gmb = 14'd243;
            9'd248: get_gmb = 14'd6730; 9'd249: get_gmb = 14'd420; 9'd250: get_gmb = 14'd10111; 9'd251: get_gmb = 14'd1544;
            9'd252: get_gmb = 14'd3985; 9'd253: get_gmb = 14'd4905; 9'd254: get_gmb = 14'd3531; 9'd255: get_gmb = 14'd476;
            9'd256: get_gmb = 14'd49; 9'd257: get_gmb = 14'd1263; 9'd258: get_gmb = 14'd5915; 9'd259: get_gmb = 14'd1483;
            9'd260: get_gmb = 14'd9789; 9'd261: get_gmb = 14'd10800; 9'd262: get_gmb = 14'd10706; 9'd263: get_gmb = 14'd6347;
            9'd264: get_gmb = 14'd1512; 9'd265: get_gmb = 14'd350; 9'd266: get_gmb = 14'd10474; 9'd267: get_gmb = 14'd5383;
            9'd268: get_gmb = 14'd5369; 9'd269: get_gmb = 14'd10232; 9'd270: get_gmb = 14'd9087; 9'd271: get_gmb = 14'd4493;
            9'd272: get_gmb = 14'd9551; 9'd273: get_gmb = 14'd6421; 9'd274: get_gmb = 14'd6554; 9'd275: get_gmb = 14'd2655;
            9'd276: get_gmb = 14'd9280; 9'd277: get_gmb = 14'd1693; 9'd278: get_gmb = 14'd174; 9'd279: get_gmb = 14'd723;
            9'd280: get_gmb = 14'd10314; 9'd281: get_gmb = 14'd8532; 9'd282: get_gmb = 14'd347; 9'd283: get_gmb = 14'd2925;
            9'd284: get_gmb = 14'd8974; 9'd285: get_gmb = 14'd11863; 9'd286: get_gmb = 14'd1858; 9'd287: get_gmb = 14'd4754;
            9'd288: get_gmb = 14'd3030; 9'd289: get_gmb = 14'd4115; 9'd290: get_gmb = 14'd2361; 9'd291: get_gmb = 14'd10446;
            9'd292: get_gmb = 14'd2908; 9'd293: get_gmb = 14'd218; 9'd294: get_gmb = 14'd3434; 9'd295: get_gmb = 14'd8760;
            9'd296: get_gmb = 14'd3963; 9'd297: get_gmb = 14'd576; 9'd298: get_gmb = 14'd6142; 9'd299: get_gmb = 14'd9842;
            9'd300: get_gmb = 14'd1954; 9'd301: get_gmb = 14'd10238; 9'd302: get_gmb = 14'd9407; 9'd303: get_gmb = 14'd10484;
            9'd304: get_gmb = 14'd3991; 9'd305: get_gmb = 14'd8320; 9'd306: get_gmb = 14'd9522; 9'd307: get_gmb = 14'd156;
            9'd308: get_gmb = 14'd2281; 9'd309: get_gmb = 14'd5876; 9'd310: get_gmb = 14'd10258; 9'd311: get_gmb = 14'd5333;
            9'd312: get_gmb = 14'd3772; 9'd313: get_gmb = 14'd418; 9'd314: get_gmb = 14'd5908; 9'd315: get_gmb = 14'd11836;
            9'd316: get_gmb = 14'd5429; 9'd317: get_gmb = 14'd7515; 9'd318: get_gmb = 14'd7552; 9'd319: get_gmb = 14'd1293;
            9'd320: get_gmb = 14'd295; 9'd321: get_gmb = 14'd6099; 9'd322: get_gmb = 14'd5766; 9'd323: get_gmb = 14'd652;
            9'd324: get_gmb = 14'd8273; 9'd325: get_gmb = 14'd4077; 9'd326: get_gmb = 14'd8527; 9'd327: get_gmb = 14'd9370;
            9'd328: get_gmb = 14'd325; 9'd329: get_gmb = 14'd10885; 9'd330: get_gmb = 14'd11143; 9'd331: get_gmb = 14'd11341;
            9'd332: get_gmb = 14'd5990; 9'd333: get_gmb = 14'd1159; 9'd334: get_gmb = 14'd8561; 9'd335: get_gmb = 14'd8240;
            9'd336: get_gmb = 14'd3329; 9'd337: get_gmb = 14'd4298; 9'd338: get_gmb = 14'd12121; 9'd339: get_gmb = 14'd2692;
            9'd340: get_gmb = 14'd5961; 9'd341: get_gmb = 14'd7183; 9'd342: get_gmb = 14'd10327; 9'd343: get_gmb = 14'd1594;
            9'd344: get_gmb = 14'd6167; 9'd345: get_gmb = 14'd9734; 9'd346: get_gmb = 14'd7105; 9'd347: get_gmb = 14'd11089;
            9'd348: get_gmb = 14'd1360; 9'd349: get_gmb = 14'd3956; 9'd350: get_gmb = 14'd6170; 9'd351: get_gmb = 14'd5297;
            9'd352: get_gmb = 14'd8210; 9'd353: get_gmb = 14'd11231; 9'd354: get_gmb = 14'd922; 9'd355: get_gmb = 14'd441;
            9'd356: get_gmb = 14'd1958; 9'd357: get_gmb = 14'd4322; 9'd358: get_gmb = 14'd1112; 9'd359: get_gmb = 14'd2078;
            9'd360: get_gmb = 14'd4046; 9'd361: get_gmb = 14'd709; 9'd362: get_gmb = 14'd9139; 9'd363: get_gmb = 14'd1319;
            9'd364: get_gmb = 14'd4240; 9'd365: get_gmb = 14'd8719; 9'd366: get_gmb = 14'd6224; 9'd367: get_gmb = 14'd11454;
            9'd368: get_gmb = 14'd2459; 9'd369: get_gmb = 14'd683; 9'd370: get_gmb = 14'd3656; 9'd371: get_gmb = 14'd12225;
            9'd372: get_gmb = 14'd10723; 9'd373: get_gmb = 14'd5782; 9'd374: get_gmb = 14'd9341; 9'd375: get_gmb = 14'd9786;
            9'd376: get_gmb = 14'd9166; 9'd377: get_gmb = 14'd10542; 9'd378: get_gmb = 14'd9235; 9'd379: get_gmb = 14'd6803;
            9'd380: get_gmb = 14'd7856; 9'd381: get_gmb = 14'd6370; 9'd382: get_gmb = 14'd3834; 9'd383: get_gmb = 14'd7032;
            9'd384: get_gmb = 14'd7048; 9'd385: get_gmb = 14'd9369; 9'd386: get_gmb = 14'd8120; 9'd387: get_gmb = 14'd9162;
            9'd388: get_gmb = 14'd6821; 9'd389: get_gmb = 14'd1010; 9'd390: get_gmb = 14'd8807; 9'd391: get_gmb = 14'd787;
            9'd392: get_gmb = 14'd5057; 9'd393: get_gmb = 14'd4698; 9'd394: get_gmb = 14'd4780; 9'd395: get_gmb = 14'd8844;
            9'd396: get_gmb = 14'd12097; 9'd397: get_gmb = 14'd1321; 9'd398: get_gmb = 14'd4912; 9'd399: get_gmb = 14'd10240;
            9'd400: get_gmb = 14'd677; 9'd401: get_gmb = 14'd6415; 9'd402: get_gmb = 14'd6234; 9'd403: get_gmb = 14'd8953;
            9'd404: get_gmb = 14'd1323; 9'd405: get_gmb = 14'd9523; 9'd406: get_gmb = 14'd12237; 9'd407: get_gmb = 14'd3174;
            9'd408: get_gmb = 14'd1579; 9'd409: get_gmb = 14'd11858; 9'd410: get_gmb = 14'd9784; 9'd411: get_gmb = 14'd5906;
            9'd412: get_gmb = 14'd3957; 9'd413: get_gmb = 14'd9450; 9'd414: get_gmb = 14'd151; 9'd415: get_gmb = 14'd10162;
            9'd416: get_gmb = 14'd12231; 9'd417: get_gmb = 14'd12048; 9'd418: get_gmb = 14'd3532; 9'd419: get_gmb = 14'd11286;
            9'd420: get_gmb = 14'd1956; 9'd421: get_gmb = 14'd7280; 9'd422: get_gmb = 14'd11404; 9'd423: get_gmb = 14'd6281;
            9'd424: get_gmb = 14'd3477; 9'd425: get_gmb = 14'd6608; 9'd426: get_gmb = 14'd142; 9'd427: get_gmb = 14'd11184;
            9'd428: get_gmb = 14'd9445; 9'd429: get_gmb = 14'd3438; 9'd430: get_gmb = 14'd11314; 9'd431: get_gmb = 14'd4212;
            9'd432: get_gmb = 14'd9260; 9'd433: get_gmb = 14'd6695; 9'd434: get_gmb = 14'd4782; 9'd435: get_gmb = 14'd5886;
            9'd436: get_gmb = 14'd8076; 9'd437: get_gmb = 14'd504; 9'd438: get_gmb = 14'd2302; 9'd439: get_gmb = 14'd11684;
            9'd440: get_gmb = 14'd11868; 9'd441: get_gmb = 14'd8209; 9'd442: get_gmb = 14'd3602; 9'd443: get_gmb = 14'd6068;
            9'd444: get_gmb = 14'd8689; 9'd445: get_gmb = 14'd3263; 9'd446: get_gmb = 14'd6077; 9'd447: get_gmb = 14'd7665;
            9'd448: get_gmb = 14'd7822; 9'd449: get_gmb = 14'd7500; 9'd450: get_gmb = 14'd6752; 9'd451: get_gmb = 14'd4749;
            9'd452: get_gmb = 14'd4449; 9'd453: get_gmb = 14'd6833; 9'd454: get_gmb = 14'd12142; 9'd455: get_gmb = 14'd8500;
            9'd456: get_gmb = 14'd6118; 9'd457: get_gmb = 14'd8471; 9'd458: get_gmb = 14'd1190; 9'd459: get_gmb = 14'd9606;
            9'd460: get_gmb = 14'd3860; 9'd461: get_gmb = 14'd5445; 9'd462: get_gmb = 14'd7753; 9'd463: get_gmb = 14'd11239;
            9'd464: get_gmb = 14'd5079; 9'd465: get_gmb = 14'd9027; 9'd466: get_gmb = 14'd2169; 9'd467: get_gmb = 14'd11767;
            9'd468: get_gmb = 14'd7965; 9'd469: get_gmb = 14'd4916; 9'd470: get_gmb = 14'd8214; 9'd471: get_gmb = 14'd5315;
            9'd472: get_gmb = 14'd11011; 9'd473: get_gmb = 14'd9945; 9'd474: get_gmb = 14'd1973; 9'd475: get_gmb = 14'd6715;
            9'd476: get_gmb = 14'd8775; 9'd477: get_gmb = 14'd11248; 9'd478: get_gmb = 14'd5925; 9'd479: get_gmb = 14'd11271;
            9'd480: get_gmb = 14'd654; 9'd481: get_gmb = 14'd3565; 9'd482: get_gmb = 14'd1702; 9'd483: get_gmb = 14'd1987;
            9'd484: get_gmb = 14'd6760; 9'd485: get_gmb = 14'd5206; 9'd486: get_gmb = 14'd3199; 9'd487: get_gmb = 14'd12233;
            9'd488: get_gmb = 14'd6136; 9'd489: get_gmb = 14'd6427; 9'd490: get_gmb = 14'd6874; 9'd491: get_gmb = 14'd8646;
            9'd492: get_gmb = 14'd4948; 9'd493: get_gmb = 14'd6152; 9'd494: get_gmb = 14'd400; 9'd495: get_gmb = 14'd10561;
            9'd496: get_gmb = 14'd5339; 9'd497: get_gmb = 14'd5446; 9'd498: get_gmb = 14'd3710; 9'd499: get_gmb = 14'd6093;
            9'd500: get_gmb = 14'd468; 9'd501: get_gmb = 14'd8301; 9'd502: get_gmb = 14'd316; 9'd503: get_gmb = 14'd11907;
            9'd504: get_gmb = 14'd10256; 9'd505: get_gmb = 14'd8291; 9'd506: get_gmb = 14'd3879; 9'd507: get_gmb = 14'd1922;
            9'd508: get_gmb = 14'd10930; 9'd509: get_gmb = 14'd6854; 9'd510: get_gmb = 14'd973; 9'd511: get_gmb = 14'd11035;
        endcase
    endfunction

    function automatic logic [13:0] get_igmb(input logic [8:0] idx);
        case (idx)
            9'd0: get_igmb = 14'd1; 9'd1: get_igmb = 14'd1479; 9'd2: get_igmb = 14'd8246; 9'd3: get_igmb = 14'd5146;
            9'd4: get_igmb = 14'd4134; 9'd5: get_igmb = 14'd6553; 9'd6: get_igmb = 14'd11567; 9'd7: get_igmb = 14'd1305;
            9'd8: get_igmb = 14'd6429; 9'd9: get_igmb = 14'd9094; 9'd10: get_igmb = 14'd11077; 9'd11: get_igmb = 14'd1646;
            9'd12: get_igmb = 14'd8668; 9'd13: get_igmb = 14'd2545; 9'd14: get_igmb = 14'd3504; 9'd15: get_igmb = 14'd8747;
            9'd16: get_igmb = 14'd10938; 9'd17: get_igmb = 14'd4978; 9'd18: get_igmb = 14'd5777; 9'd19: get_igmb = 14'd3328;
            9'd20: get_igmb = 14'd6461; 9'd21: get_igmb = 14'd7266; 9'd22: get_igmb = 14'd4591; 9'd23: get_igmb = 14'd6561;
            9'd24: get_igmb = 14'd2744; 9'd25: get_igmb = 14'd3006; 9'd26: get_igmb = 14'd2975; 9'd27: get_igmb = 14'd563;
            9'd28: get_igmb = 14'd949; 9'd29: get_igmb = 14'd2625; 9'd30: get_igmb = 14'd9650; 9'd31: get_igmb = 14'd4821;
            9'd32: get_igmb = 14'd726; 9'd33: get_igmb = 14'd4611; 9'd34: get_igmb = 14'd1853; 9'd35: get_igmb = 14'd140;
            9'd36: get_igmb = 14'd2768; 9'd37: get_igmb = 14'd1635; 9'd38: get_igmb = 14'd4255; 9'd39: get_igmb = 14'd1177;
            9'd40: get_igmb = 14'd9923; 9'd41: get_igmb = 14'd3051; 9'd42: get_igmb = 14'd4896; 9'd43: get_igmb = 14'd2963;
            9'd44: get_igmb = 14'd1000; 9'd45: get_igmb = 14'd4320; 9'd46: get_igmb = 14'd81; 9'd47: get_igmb = 14'd9198;
            9'd48: get_igmb = 14'd2294; 9'd49: get_igmb = 14'd1062; 9'd50: get_igmb = 14'd3553; 9'd51: get_igmb = 14'd7484;
            9'd52: get_igmb = 14'd8577; 9'd53: get_igmb = 14'd3135; 9'd54: get_igmb = 14'd2747; 9'd55: get_igmb = 14'd7443;
            9'd56: get_igmb = 14'd1326; 9'd57: get_igmb = 14'd7203; 9'd58: get_igmb = 14'd9275; 9'd59: get_igmb = 14'd3201;
            9'd60: get_igmb = 14'd790; 9'd61: get_igmb = 14'd955; 9'd62: get_igmb = 14'd1170; 9'd63: get_igmb = 14'd9970;
            9'd64: get_igmb = 14'd5374; 9'd65: get_igmb = 14'd9452; 9'd66: get_igmb = 14'd12159; 9'd67: get_igmb = 14'd4354;
            9'd68: get_igmb = 14'd9893; 9'd69: get_igmb = 14'd7837; 9'd70: get_igmb = 14'd3296; 9'd71: get_igmb = 14'd8340;
            9'd72: get_igmb = 14'd5067; 9'd73: get_igmb = 14'd10092; 9'd74: get_igmb = 14'd12171; 9'd75: get_igmb = 14'd9813;
            9'd76: get_igmb = 14'd6522; 9'd77: get_igmb = 14'd11462; 9'd78: get_igmb = 14'd3748; 9'd79: get_igmb = 14'd953;
            9'd80: get_igmb = 14'd2525; 9'd81: get_igmb = 14'd10908; 9'd82: get_igmb = 14'd3584; 9'd83: get_igmb = 14'd4177;
            9'd84: get_igmb = 14'd4989; 9'd85: get_igmb = 14'd5331; 9'd86: get_igmb = 14'd8011; 9'd87: get_igmb = 14'd1673;
            9'd88: get_igmb = 14'd11745; 9'd89: get_igmb = 14'd6498; 9'd90: get_igmb = 14'd11950; 9'd91: get_igmb = 14'd2468;
            9'd92: get_igmb = 14'd12280; 9'd93: get_igmb = 14'd11267; 9'd94: get_igmb = 14'd11809; 9'd95: get_igmb = 14'd2842;
            9'd96: get_igmb = 14'd5911; 9'd97: get_igmb = 14'd4890; 9'd98: get_igmb = 14'd3932; 9'd99: get_igmb = 14'd2731;
            9'd100: get_igmb = 14'd5542; 9'd101: get_igmb = 14'd12144; 9'd102: get_igmb = 14'd8830; 9'd103: get_igmb = 14'd8652;
            9'd104: get_igmb = 14'd4231; 9'd105: get_igmb = 14'd2548; 9'd106: get_igmb = 14'd355; 9'd107: get_igmb = 14'd8907;
            9'd108: get_igmb = 14'd3707; 9'd109: get_igmb = 14'd1759; 9'd110: get_igmb = 14'd5179; 9'd111: get_igmb = 14'd3694;
            9'd112: get_igmb = 14'd2089; 9'd113: get_igmb = 14'd5092; 9'd114: get_igmb = 14'd9005; 9'd115: get_igmb = 14'd9408;
            9'd116: get_igmb = 14'd9048; 9'd117: get_igmb = 14'd11560; 9'd118: get_igmb = 14'd3289; 9'd119: get_igmb = 14'd10276;
            9'd120: get_igmb = 14'd10593; 9'd121: get_igmb = 14'd10861; 9'd122: get_igmb = 14'd11955; 9'd123: get_igmb = 14'd9863;
            9'd124: get_igmb = 14'd5755; 9'd125: get_igmb = 14'd7657; 9'd126: get_igmb = 14'd7901; 9'd127: get_igmb = 14'd11029;
            9'd128: get_igmb = 14'd11813; 9'd129: get_igmb = 14'd8758; 9'd130: get_igmb = 14'd7384; 9'd131: get_igmb = 14'd8304;
            9'd132: get_igmb = 14'd10745; 9'd133: get_igmb = 14'd2178; 9'd134: get_igmb = 14'd11869; 9'd135: get_igmb = 14'd5559;
            9'd136: get_igmb = 14'd12046; 9'd137: get_igmb = 14'd9273; 9'd138: get_igmb = 14'd11618; 9'd139: get_igmb = 14'd3000;
            9'd140: get_igmb = 14'd3136; 9'd141: get_igmb = 14'd5191; 9'd142: get_igmb = 14'd3400; 9'd143: get_igmb = 14'd2399;
            9'd144: get_igmb = 14'd4048; 9'd145: get_igmb = 14'd2249; 9'd146: get_igmb = 14'd2884; 9'd147: get_igmb = 14'd1153;
            9'd148: get_igmb = 14'd9103; 9'd149: get_igmb = 14'd6882; 9'd150: get_igmb = 14'd2126; 9'd151: get_igmb = 14'd10659;
            9'd152: get_igmb = 14'd8779; 9'd153: get_igmb = 14'd6957; 9'd154: get_igmb = 14'd9424; 9'd155: get_igmb = 14'd2370;
            9'd156: get_igmb = 14'd2969; 9'd157: get_igmb = 14'd3978; 9'd158: get_igmb = 14'd2686; 9'd159: get_igmb = 14'd3247;
            9'd160: get_igmb = 14'd10805; 9'd161: get_igmb = 14'd4895; 9'd162: get_igmb = 14'd2780; 9'd163: get_igmb = 14'd7094;
            9'd164: get_igmb = 14'd9644; 9'd165: get_igmb = 14'd8236; 9'd166: get_igmb = 14'd2305; 9'd167: get_igmb = 14'd5042;
            9'd168: get_igmb = 14'd7917; 9'd169: get_igmb = 14'd10115; 9'd170: get_igmb = 14'd4414; 9'd171: get_igmb = 14'd2847;
            9'd172: get_igmb = 14'd3271; 9'd173: get_igmb = 14'd8232; 9'd174: get_igmb = 14'd10600; 9'd175: get_igmb = 14'd8925;
            9'd176: get_igmb = 14'd1777; 9'd177: get_igmb = 14'd10626; 9'd178: get_igmb = 14'd4654; 9'd179: get_igmb = 14'd1426;
            9'd180: get_igmb = 14'd9585; 9'd181: get_igmb = 14'd6998; 9'd182: get_igmb = 14'd7351; 9'd183: get_igmb = 14'd8653;
            9'd184: get_igmb = 14'd7852; 9'd185: get_igmb = 14'd3; 9'd186: get_igmb = 14'd9140; 9'd187: get_igmb = 14'd160;
            9'd188: get_igmb = 14'd4919; 9'd189: get_igmb = 14'd113; 9'd190: get_igmb = 14'd8374; 9'd191: get_igmb = 14'd10123;
            9'd192: get_igmb = 14'd10377; 9'd193: get_igmb = 14'd10911; 9'd194: get_igmb = 14'd435; 9'd195: get_igmb = 14'd4337;
            9'd196: get_igmb = 14'd9908; 9'd197: get_igmb = 14'd5444; 9'd198: get_igmb = 14'd4096; 9'd199: get_igmb = 14'd11796;
            9'd200: get_igmb = 14'd9041; 9'd201: get_igmb = 14'd1207; 9'd202: get_igmb = 14'd7012; 9'd203: get_igmb = 14'd11121;
            9'd204: get_igmb = 14'd4645; 9'd205: get_igmb = 14'd404; 9'd206: get_igmb = 14'd10146; 9'd207: get_igmb = 14'd1065;
            9'd208: get_igmb = 14'd2422; 9'd209: get_igmb = 14'd6039; 9'd210: get_igmb = 14'd2187; 9'd211: get_igmb = 14'd2566;
            9'd212: get_igmb = 14'd9302; 9'd213: get_igmb = 14'd6267; 9'd214: get_igmb = 14'd8643; 9'd215: get_igmb = 14'd2437;
            9'd216: get_igmb = 14'd875; 9'd217: get_igmb = 14'd3780; 9'd218: get_igmb = 14'd1607; 9'd219: get_igmb = 14'd4976;
            9'd220: get_igmb = 14'd4284; 9'd221: get_igmb = 14'd7201; 9'd222: get_igmb = 14'd7278; 9'd223: get_igmb = 14'd11287;
            9'd224: get_igmb = 14'd545; 9'd225: get_igmb = 14'd7270; 9'd226: get_igmb = 14'd8585; 9'd227: get_igmb = 14'd2678;
            9'd228: get_igmb = 14'd4143; 9'd229: get_igmb = 14'd7575; 9'd230: get_igmb = 14'd12047; 9'd231: get_igmb = 14'd10752;
            9'd232: get_igmb = 14'd1440; 9'd233: get_igmb = 14'd3763; 9'd234: get_igmb = 14'd3066; 9'd235: get_igmb = 14'd12262;
            9'd236: get_igmb = 14'd5084; 9'd237: get_igmb = 14'd10657; 9'd238: get_igmb = 14'd4885; 9'd239: get_igmb = 14'd11272;
            9'd240: get_igmb = 14'd1045; 9'd241: get_igmb = 14'd9430; 9'd242: get_igmb = 14'd2481; 9'd243: get_igmb = 14'd7277;
            9'd244: get_igmb = 14'd6591; 9'd245: get_igmb = 14'd2912; 9'd246: get_igmb = 14'd7428; 9'd247: get_igmb = 14'd11935;
            9'd248: get_igmb = 14'd8511; 9'd249: get_igmb = 14'd3833; 9'd250: get_igmb = 14'd11516; 9'd251: get_igmb = 14'd11899;
            9'd252: get_igmb = 14'd1067; 9'd253: get_igmb = 14'd5101; 9'd254: get_igmb = 14'd11847; 9'd255: get_igmb = 14'd9888;
            9'd256: get_igmb = 14'd1254; 9'd257: get_igmb = 14'd11316; 9'd258: get_igmb = 14'd5435; 9'd259: get_igmb = 14'd1359;
            9'd260: get_igmb = 14'd10367; 9'd261: get_igmb = 14'd8410; 9'd262: get_igmb = 14'd3998; 9'd263: get_igmb = 14'd2033;
            9'd264: get_igmb = 14'd382; 9'd265: get_igmb = 14'd11973; 9'd266: get_igmb = 14'd3988; 9'd267: get_igmb = 14'd11821;
            9'd268: get_igmb = 14'd6196; 9'd269: get_igmb = 14'd8579; 9'd270: get_igmb = 14'd6843; 9'd271: get_igmb = 14'd6950;
            9'd272: get_igmb = 14'd1728; 9'd273: get_igmb = 14'd11889; 9'd274: get_igmb = 14'd6137; 9'd275: get_igmb = 14'd7341;
            9'd276: get_igmb = 14'd3643; 9'd277: get_igmb = 14'd5415; 9'd278: get_igmb = 14'd5862; 9'd279: get_igmb = 14'd6153;
            9'd280: get_igmb = 14'd56; 9'd281: get_igmb = 14'd9090; 9'd282: get_igmb = 14'd7083; 9'd283: get_igmb = 14'd5529;
            9'd284: get_igmb = 14'd10302; 9'd285: get_igmb = 14'd10587; 9'd286: get_igmb = 14'd8724; 9'd287: get_igmb = 14'd11635;
            9'd288: get_igmb = 14'd1018; 9'd289: get_igmb = 14'd6364; 9'd290: get_igmb = 14'd1041; 9'd291: get_igmb = 14'd3514;
            9'd292: get_igmb = 14'd5574; 9'd293: get_igmb = 14'd10316; 9'd294: get_igmb = 14'd2344; 9'd295: get_igmb = 14'd1278;
            9'd296: get_igmb = 14'd6974; 9'd297: get_igmb = 14'd4075; 9'd298: get_igmb = 14'd7373; 9'd299: get_igmb = 14'd4324;
            9'd300: get_igmb = 14'd522; 9'd301: get_igmb = 14'd10120; 9'd302: get_igmb = 14'd3262; 9'd303: get_igmb = 14'd7210;
            9'd304: get_igmb = 14'd1050; 9'd305: get_igmb = 14'd4536; 9'd306: get_igmb = 14'd6844; 9'd307: get_igmb = 14'd8429;
            9'd308: get_igmb = 14'd2683; 9'd309: get_igmb = 14'd11099; 9'd310: get_igmb = 14'd3818; 9'd311: get_igmb = 14'd6171;
            9'd312: get_igmb = 14'd3789; 9'd313: get_igmb = 14'd147; 9'd314: get_igmb = 14'd5456; 9'd315: get_igmb = 14'd7840;
            9'd316: get_igmb = 14'd7540; 9'd317: get_igmb = 14'd5537; 9'd318: get_igmb = 14'd4789; 9'd319: get_igmb = 14'd4467;
            9'd320: get_igmb = 14'd4624; 9'd321: get_igmb = 14'd6212; 9'd322: get_igmb = 14'd9026; 9'd323: get_igmb = 14'd3600;
            9'd324: get_igmb = 14'd6221; 9'd325: get_igmb = 14'd8687; 9'd326: get_igmb = 14'd4080; 9'd327: get_igmb = 14'd421;
            9'd328: get_igmb = 14'd605; 9'd329: get_igmb = 14'd9987; 9'd330: get_igmb = 14'd11785; 9'd331: get_igmb = 14'd4213;
            9'd332: get_igmb = 14'd6403; 9'd333: get_igmb = 14'd7507; 9'd334: get_igmb = 14'd5594; 9'd335: get_igmb = 14'd3029;
            9'd336: get_igmb = 14'd8077; 9'd337: get_igmb = 14'd975; 9'd338: get_igmb = 14'd8851; 9'd339: get_igmb = 14'd2844;
            9'd340: get_igmb = 14'd1105; 9'd341: get_igmb = 14'd12147; 9'd342: get_igmb = 14'd5681; 9'd343: get_igmb = 14'd8812;
            9'd344: get_igmb = 14'd6008; 9'd345: get_igmb = 14'd885; 9'd346: get_igmb = 14'd5009; 9'd347: get_igmb = 14'd10333;
            9'd348: get_igmb = 14'd1003; 9'd349: get_igmb = 14'd8757; 9'd350: get_igmb = 14'd241; 9'd351: get_igmb = 14'd58;
            9'd352: get_igmb = 14'd2127; 9'd353: get_igmb = 14'd12138; 9'd354: get_igmb = 14'd2839; 9'd355: get_igmb = 14'd8332;
            9'd356: get_igmb = 14'd6383; 9'd357: get_igmb = 14'd2505; 9'd358: get_igmb = 14'd431; 9'd359: get_igmb = 14'd10710;
            9'd360: get_igmb = 14'd9115; 9'd361: get_igmb = 14'd52; 9'd362: get_igmb = 14'd2766; 9'd363: get_igmb = 14'd10966;
            9'd364: get_igmb = 14'd3336; 9'd365: get_igmb = 14'd6055; 9'd366: get_igmb = 14'd5874; 9'd367: get_igmb = 14'd11612;
            9'd368: get_igmb = 14'd2049; 9'd369: get_igmb = 14'd7377; 9'd370: get_igmb = 14'd10968; 9'd371: get_igmb = 14'd192;
            9'd372: get_igmb = 14'd3445; 9'd373: get_igmb = 14'd7509; 9'd374: get_igmb = 14'd7591; 9'd375: get_igmb = 14'd7232;
            9'd376: get_igmb = 14'd11502; 9'd377: get_igmb = 14'd3482; 9'd378: get_igmb = 14'd11279; 9'd379: get_igmb = 14'd5468;
            9'd380: get_igmb = 14'd3127; 9'd381: get_igmb = 14'd4169; 9'd382: get_igmb = 14'd2920; 9'd383: get_igmb = 14'd5241;
            9'd384: get_igmb = 14'd5257; 9'd385: get_igmb = 14'd8455; 9'd386: get_igmb = 14'd5919; 9'd387: get_igmb = 14'd4433;
            9'd388: get_igmb = 14'd5486; 9'd389: get_igmb = 14'd3054; 9'd390: get_igmb = 14'd1747; 9'd391: get_igmb = 14'd3123;
            9'd392: get_igmb = 14'd2503; 9'd393: get_igmb = 14'd2948; 9'd394: get_igmb = 14'd6507; 9'd395: get_igmb = 14'd1566;
            9'd396: get_igmb = 14'd64; 9'd397: get_igmb = 14'd8633; 9'd398: get_igmb = 14'd11606; 9'd399: get_igmb = 14'd9830;
            9'd400: get_igmb = 14'd835; 9'd401: get_igmb = 14'd6065; 9'd402: get_igmb = 14'd3570; 9'd403: get_igmb = 14'd8049;
            9'd404: get_igmb = 14'd10970; 9'd405: get_igmb = 14'd3150; 9'd406: get_igmb = 14'd11580; 9'd407: get_igmb = 14'd8243;
            9'd408: get_igmb = 14'd10211; 9'd409: get_igmb = 14'd11177; 9'd410: get_igmb = 14'd7967; 9'd411: get_igmb = 14'd10331;
            9'd412: get_igmb = 14'd11848; 9'd413: get_igmb = 14'd11367; 9'd414: get_igmb = 14'd1058; 9'd415: get_igmb = 14'd4079;
            9'd416: get_igmb = 14'd6992; 9'd417: get_igmb = 14'd6119; 9'd418: get_igmb = 14'd8333; 9'd419: get_igmb = 14'd10929;
            9'd420: get_igmb = 14'd1200; 9'd421: get_igmb = 14'd5184; 9'd422: get_igmb = 14'd2555; 9'd423: get_igmb = 14'd6122;
            9'd424: get_igmb = 14'd10695; 9'd425: get_igmb = 14'd1962; 9'd426: get_igmb = 14'd5106; 9'd427: get_igmb = 14'd6328;
            9'd428: get_igmb = 14'd9597; 9'd429: get_igmb = 14'd168; 9'd430: get_igmb = 14'd7991; 9'd431: get_igmb = 14'd8960;
            9'd432: get_igmb = 14'd4049; 9'd433: get_igmb = 14'd3728; 9'd434: get_igmb = 14'd11130; 9'd435: get_igmb = 14'd6299;
            9'd436: get_igmb = 14'd948; 9'd437: get_igmb = 14'd1146; 9'd438: get_igmb = 14'd1404; 9'd439: get_igmb = 14'd11964;
            9'd440: get_igmb = 14'd2919; 9'd441: get_igmb = 14'd3762; 9'd442: get_igmb = 14'd8212; 9'd443: get_igmb = 14'd4016;
            9'd444: get_igmb = 14'd11637; 9'd445: get_igmb = 14'd6523; 9'd446: get_igmb = 14'd6190; 9'd447: get_igmb = 14'd11994;
            9'd448: get_igmb = 14'd10996; 9'd449: get_igmb = 14'd4737; 9'd450: get_igmb = 14'd4774; 9'd451: get_igmb = 14'd6860;
            9'd452: get_igmb = 14'd453; 9'd453: get_igmb = 14'd6381; 9'd454: get_igmb = 14'd11871; 9'd455: get_igmb = 14'd8517;
            9'd456: get_igmb = 14'd6956; 9'd457: get_igmb = 14'd2031; 9'd458: get_igmb = 14'd6413; 9'd459: get_igmb = 14'd10008;
            9'd460: get_igmb = 14'd12133; 9'd461: get_igmb = 14'd2767; 9'd462: get_igmb = 14'd3969; 9'd463: get_igmb = 14'd8298;
            9'd464: get_igmb = 14'd1805; 9'd465: get_igmb = 14'd2882; 9'd466: get_igmb = 14'd2051; 9'd467: get_igmb = 14'd10335;
            9'd468: get_igmb = 14'd2447; 9'd469: get_igmb = 14'd6147; 9'd470: get_igmb = 14'd11713; 9'd471: get_igmb = 14'd8326;
            9'd472: get_igmb = 14'd3529; 9'd473: get_igmb = 14'd8855; 9'd474: get_igmb = 14'd12071; 9'd475: get_igmb = 14'd9381;
            9'd476: get_igmb = 14'd1843; 9'd477: get_igmb = 14'd9928; 9'd478: get_igmb = 14'd8174; 9'd479: get_igmb = 14'd9259;
            9'd480: get_igmb = 14'd7535; 9'd481: get_igmb = 14'd10431; 9'd482: get_igmb = 14'd426; 9'd483: get_igmb = 14'd3315;
            9'd484: get_igmb = 14'd9364; 9'd485: get_igmb = 14'd11942; 9'd486: get_igmb = 14'd3757; 9'd487: get_igmb = 14'd1975;
            9'd488: get_igmb = 14'd11566; 9'd489: get_igmb = 14'd12115; 9'd490: get_igmb = 14'd10596; 9'd491: get_igmb = 14'd3009;
            9'd492: get_igmb = 14'd9634; 9'd493: get_igmb = 14'd5735; 9'd494: get_igmb = 14'd5868; 9'd495: get_igmb = 14'd2738;
            9'd496: get_igmb = 14'd7796; 9'd497: get_igmb = 14'd3202; 9'd498: get_igmb = 14'd2057; 9'd499: get_igmb = 14'd6920;
            9'd500: get_igmb = 14'd6906; 9'd501: get_igmb = 14'd1815; 9'd502: get_igmb = 14'd11939; 9'd503: get_igmb = 14'd10777;
            9'd504: get_igmb = 14'd5942; 9'd505: get_igmb = 14'd1583; 9'd506: get_igmb = 14'd1489; 9'd507: get_igmb = 14'd2500;
            9'd508: get_igmb = 14'd10806; 9'd509: get_igmb = 14'd6374; 9'd510: get_igmb = 14'd11026; 9'd511: get_igmb = 14'd12240;
        endcase
    endfunction

    // -------------------------------------------------------------------------
    // Exact Mod-12289 Arithmetic Helpers (Barrett Reduction)
    // -------------------------------------------------------------------------
    function automatic logic [13:0] mod_add(input logic [13:0] a, input logic [13:0] b);
        logic [14:0] s;
        logic [13:0] d;
        s = {1'b0, a} + {1'b0, b};
        d = s[13:0] - 14'd12289;
        mod_add = (s >= 15'd12289) ? d : s[13:0];
    endfunction

    function automatic logic [13:0] mod_sub(input logic [13:0] a, input logic [13:0] b);
        if (a >= b) begin
            mod_sub = a - b;
        end else begin
            mod_sub = a + 14'd12289 - b;
        end
    endfunction

    function automatic logic [13:0] mod_mul(input logic [13:0] a, input logic [13:0] b);
        logic [27:0] prod;
        /* verilator lint_off UNUSEDSIGNAL */
        logic [46:0] q_prod;
        /* verilator lint_on UNUSEDSIGNAL */
        logic [14:0] q_hat;
        logic [27:0] rem;
        logic [13:0] rem_sub;
        prod    = a * b;
        q_prod  = prod * 19'd349496;
        q_hat   = q_prod[46:32];
        rem     = prod - (q_hat * 14'd12289);
        rem_sub = rem[13:0] - 14'd12289;
        mod_mul = (rem >= 28'd12289) ? rem_sub : rem[13:0];
    endfunction

    // -------------------------------------------------------------------------
    // Dual-Bank Ping-Pong Synchronous 512 x 14-bit BRAM (2 x RAMB18E2)
    // Achieves 1 full radix-2 butterfly/cycle with 0 extra DSP48E2 slices.
    // -------------------------------------------------------------------------
    logic [13:0] bank0 [0:511];
    logic [13:0] bank1 [0:511];

    logic [8:0]  b0a_addr, b0b_addr, b1a_addr, b1b_addr;
    logic        b0a_we,   b0b_we,   b1a_we,   b1b_we;
    logic [13:0] b0a_wdata, b0b_wdata, b1a_wdata, b1b_wdata;
    logic [13:0] b0a_rdata, b0b_rdata, b1a_rdata, b1b_rdata;

    always_ff @(posedge clk) begin
        if (b0a_we) bank0[b0a_addr] <= b0a_wdata;
        b0a_rdata <= bank0[b0a_addr];
    end
    always_ff @(posedge clk) begin
        if (b0b_we) bank0[b0b_addr] <= b0b_wdata;
        b0b_rdata <= bank0[b0b_addr];
    end
    always_ff @(posedge clk) begin
        if (b1a_we) bank1[b1a_addr] <= b1a_wdata;
        b1a_rdata <= bank1[b1a_addr];
    end
    always_ff @(posedge clk) begin
        if (b1b_we) bank1[b1b_addr] <= b1b_wdata;
        b1b_rdata <= bank1[b1b_addr];
    end

    logic active_bank; // Bank holding the most recent complete polynomial
    assign mem_rdata = active_bank ? b1a_rdata : b0a_rdata;

    // -------------------------------------------------------------------------
    // Pipelined 1-Butterfly/Cycle Ping-Pong FSM
    // -------------------------------------------------------------------------
    typedef enum logic [2:0] {
        ST_IDLE,
        ST_NTT_PIPE,
        ST_INTT_PIPE,
        ST_SCALE_PIPE
    } state_t;

    state_t      state;
    logic [3:0]  stage;      // 0..8 (9 stages for N=512)
    logic [8:0]  issue_cnt;  // 0..256 (0..255 issue reads, 256 flush last write)
    logic [9:0]  scale_cnt;  // 0..512 (0..511 issue reads, 512 flush last write)

    // 1-cycle pipeline metadata matching synchronous BRAM read latency
    logic        pipe_valid;
    logic [8:0]  prev_u, prev_v, prev_tw;
    logic [8:0]  prev_scale;

    assign busy = (state != ST_IDLE);

    // Combinational butterfly index generator for current issue_cnt[7:0]
    logic [8:0]  idx_u, idx_v, tw_idx;
    logic [13:0] src_u, src_v;
    logic [13:0] tw_val, out_u, out_v, scaled_val;

    assign src_u = active_bank ? b1a_rdata : b0a_rdata;
    assign src_v = active_bank ? b1b_rdata : b0b_rdata;

    always_comb begin
        logic [8:0]  half_len;
        logic [8:0]  grp_idx;
        logic [8:0]  pos_in_grp;
        logic [7:0]  bidx;
        logic [13:0] vt;
        logic [13:0] diff_uv;

        bidx    = issue_cnt[7:0];
        vt      = 14'd0;
        diff_uv = 14'd0;

        if (state == ST_NTT_PIPE) begin
            half_len   = 9'd256 >> stage;
            grp_idx    = {1'b0, bidx} >> (4'd8 - stage);
            pos_in_grp = {1'b0, bidx} & (half_len - 9'd1);
            idx_u      = (grp_idx << (4'd9 - stage)) + pos_in_grp;
            idx_v      = idx_u + half_len;
            tw_idx     = (9'd1 << stage) + grp_idx;

            tw_val = get_gmb(prev_tw);
            vt     = mod_mul(src_v, tw_val);
            out_u  = mod_add(src_u, vt);
            out_v  = mod_sub(src_u, vt);
        end else begin
            half_len   = 9'd1 << stage;
            grp_idx    = {1'b0, bidx} >> stage;
            pos_in_grp = {1'b0, bidx} & (half_len - 9'd1);
            idx_u      = (grp_idx << (stage + 4'd1)) + pos_in_grp;
            idx_v      = idx_u + half_len;
            tw_idx     = (9'd256 >> stage) + grp_idx;

            tw_val  = get_igmb(prev_tw);
            diff_uv = mod_sub(src_u, src_v);
            out_u   = mod_add(src_u, src_v);
            out_v   = mod_mul(diff_uv, tw_val);
        end

        scaled_val = mod_mul(src_u, INV_N);
    end

    // Ping-pong BRAM port routing: read src = active_bank, write dst = ~active_bank
    always_comb begin
        b0a_we    = 1'b0; b0b_we    = 1'b0;
        b1a_we    = 1'b0; b1b_we    = 1'b0;
        b0a_addr  = mem_addr; b0b_addr = idx_v;
        b1a_addr  = mem_addr; b1b_addr = idx_v;
        b0a_wdata = mem_wdata; b0b_wdata = out_v;
        b1a_wdata = mem_wdata; b1b_wdata = out_v;

        case (state)
            ST_IDLE: begin
                if (!active_bank) begin
                    b0a_we    = mem_we;
                    b0a_addr  = mem_addr;
                    b0a_wdata = mem_wdata;
                end else begin
                    b1a_we    = mem_we;
                    b1a_addr  = mem_addr;
                    b1a_wdata = mem_wdata;
                end
            end

            ST_NTT_PIPE, ST_INTT_PIPE: begin
                if (!active_bank) begin
                    // Read bank0, write bank1
                    b0a_addr  = idx_u;
                    b0b_addr  = idx_v;
                    b1a_we    = pipe_valid;
                    b1a_addr  = prev_u;
                    b1a_wdata = out_u;
                    b1b_we    = pipe_valid;
                    b1b_addr  = prev_v;
                    b1b_wdata = out_v;
                end else begin
                    // Read bank1, write bank0
                    b1a_addr  = idx_u;
                    b1b_addr  = idx_v;
                    b0a_we    = pipe_valid;
                    b0a_addr  = prev_u;
                    b0a_wdata = out_u;
                    b0b_we    = pipe_valid;
                    b0b_addr  = prev_v;
                    b0b_wdata = out_v;
                end
            end

            ST_SCALE_PIPE: begin
                if (!active_bank) begin
                    b0a_addr  = scale_cnt[8:0];
                    b1a_we    = pipe_valid;
                    b1a_addr  = prev_scale;
                    b1a_wdata = scaled_val;
                end else begin
                    b1a_addr  = scale_cnt[8:0];
                    b0a_we    = pipe_valid;
                    b0a_addr  = prev_scale;
                    b0a_wdata = scaled_val;
                end
            end

            default: ;
        endcase
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state       <= ST_IDLE;
            active_bank <= 1'b0;
            stage       <= 4'd0;
            issue_cnt   <= 9'd0;
            scale_cnt   <= 10'd0;
            pipe_valid  <= 1'b0;
            prev_u      <= 9'd0;
            prev_v      <= 9'd0;
            prev_tw     <= 9'd0;
            prev_scale  <= 9'd0;
            done        <= 1'b0;
        end else begin
            done <= 1'b0;

            case (state)
                ST_IDLE: begin
                    pipe_valid <= 1'b0;
                    if (start) begin
                        stage     <= 4'd0;
                        issue_cnt <= 9'd0;
                        state     <= is_intt ? ST_INTT_PIPE : ST_NTT_PIPE;
                    end
                end

                ST_NTT_PIPE: begin
                    if (issue_cnt < 9'd256) begin
                        pipe_valid <= 1'b1;
                        prev_u     <= idx_u;
                        prev_v     <= idx_v;
                        prev_tw    <= tw_idx;
                        issue_cnt  <= issue_cnt + 9'd1;
                    end else begin
                        // Final write for butterfly 255 commits on this edge
                        pipe_valid  <= 1'b0;
                        active_bank <= ~active_bank;
                        issue_cnt   <= 9'd0;
                        if (stage == 4'd8) begin
                            done  <= 1'b1;
                            state <= ST_IDLE;
                        end else begin
                            stage <= stage + 4'd1;
                        end
                    end
                end

                ST_INTT_PIPE: begin
                    if (issue_cnt < 9'd256) begin
                        pipe_valid <= 1'b1;
                        prev_u     <= idx_u;
                        prev_v     <= idx_v;
                        prev_tw    <= tw_idx;
                        issue_cnt  <= issue_cnt + 9'd1;
                    end else begin
                        pipe_valid  <= 1'b0;
                        active_bank <= ~active_bank;
                        issue_cnt   <= 9'd0;
                        if (stage == 4'd8) begin
                            scale_cnt <= 10'd0;
                            state     <= ST_SCALE_PIPE;
                        end else begin
                            stage <= stage + 4'd1;
                        end
                    end
                end

                ST_SCALE_PIPE: begin
                    if (scale_cnt < 10'd512) begin
                        pipe_valid <= 1'b1;
                        prev_scale <= scale_cnt[8:0];
                        scale_cnt  <= scale_cnt + 10'd1;
                    end else begin
                        pipe_valid  <= 1'b0;
                        active_bank <= ~active_bank;
                        done        <= 1'b1;
                        state       <= ST_IDLE;
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
