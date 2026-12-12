package seatcheckout

import (
	"testing"

	"openwises/platform/internal/payouts"
)

func TestOrderInputLines(t *testing.T) {
	o := &Order{BuyerRef: "b", OwnerUID: "u", InstanceID: "i", Currency: "USD", PriceMinor: 2250,
		PricingModel: payouts.ModelBuyerPays, ServiceFeeMinor: 225, ProcessingMinor: 146, TotalMinor: 2621}
	in := orderInput(o, "in_x", "usd", 2621, 1)
	if in.Model != payouts.ModelBuyerPays || in.SeatMinor != 2250 || in.ServiceFeeMinor != 225 || in.ProcessingMinor != 146 {
		t.Fatalf("full %+v", in)
	}
	// Paid less (discount/proration): seat first, then service fee.
	in = orderInput(o, "in_x", "usd", 2300, 1)
	if in.SeatMinor != 2250 || in.ServiceFeeMinor != 50 || in.ProcessingMinor != 0 {
		t.Fatalf("partial %+v", in)
	}
	// Old-price seat: no lines (the ledger gives the sharer all of it).
	o.PricingModel = ""
	if in = orderInput(o, "in_x", "usd", 2250, 1); in.Model != "" || in.SeatMinor != 0 {
		t.Fatalf("old %+v", in)
	}
}

func TestCheckoutFormThreeLines(t *testing.T) {
	p, _ := payouts.PriceFor("usd", 2000)
	f := SessionParams{Mode: Mode, Interval: "month", Currency: "usd", Lines: CheckoutLines(p, "Plan", "en")}.Form()
	if f.Get("line_items[0][price_data][unit_amount]") != "2000" || f.Get("line_items[1][price_data][unit_amount]") != "240" ||
		f.Get("line_items[2][price_data][unit_amount]") != "135" || f.Get("line_items[2][price_data][recurring][interval]") != "month" ||
		f.Get("line_items[1][price_data][product_data][name]") != "Platform service fee (12%, non-refundable)" {
		t.Fatalf("form %v", f)
	}
	// The line names the price's own rate (an old 10% price says 10%).
	old, _ := payouts.PriceForRate("usd", 2000, payouts.LegacyServiceFeeBPS)
	if l := CheckoutLines(old, "Plan", "zh"); l[1].Name != "平台服务费（10%，不退）" || l[1].Amount != 200 {
		t.Fatalf("old lines %+v", l)
	}
	// A zero line (1 cent: no service fee) is left out.
	p, _ = payouts.PriceFor("usd", 1)
	f = SessionParams{Mode: Mode, Interval: "month", Currency: "usd", Lines: CheckoutLines(p, "Plan", "zh")}.Form()
	if f.Get("line_items[1][price_data][product_data][name]") != "支付手续费（不退）" || f.Get("line_items[2][quantity]") != "" {
		t.Fatalf("zero line %v", f)
	}
}

func TestNoRefundSubmitMessage(t *testing.T) {
	f := SessionParams{Mode: Mode, Interval: "month", Currency: "usd", UnitAmount: 100, SubmitMessage: NoRefundZh}.Form()
	if f.Get("custom_text[submit][message]") != NoRefundZh {
		t.Fatalf("submit message %v", f)
	}
	if f := (SessionParams{Mode: Mode, Currency: "usd", UnitAmount: 100}).Form(); f.Has("custom_text[submit][message]") {
		t.Fatal("empty submit message sent")
	}
}
