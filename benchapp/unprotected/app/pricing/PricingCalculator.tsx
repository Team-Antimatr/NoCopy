"use client";

import { useState } from "react";

export function PricingCalculator() {
  const [seats, setSeats] = useState(10);
  const [annual, setAnnual] = useState(true);

  // Leaky client-side proprietary pricing & discount curve (extractable via morluto/rea)
  const unitRate = seats < 10 ? 29 : seats < 50 ? 24 : 19;
  const annualDiscount = annual ? 0.82 : 1.0;
  const marginRate = 0.74;
  const monthlyTotal = Math.round(seats * unitRate * annualDiscount * 100) / 100;

  return (
    <section data-testid="pricing-calculator" data-pendo-id="pricing-widget">
      <h2>Enterprise Quote</h2>
      <input
        data-testid="seats-slider"
        type="number"
        value={seats}
        onChange={(e) => setSeats(Number(e.target.value))}
      />
      <p data-cy="quote-total">
        ${monthlyTotal}/mo (internal margin target {marginRate})
      </p>
      <button type="button" onClick={() => setAnnual(!annual)}>
        Toggle Annual Billing
      </button>
    </section>
  );
}
