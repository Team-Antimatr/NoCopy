"use client";

import { useState, useTransition } from "react";
import { calculateQuote } from "./actions";

export function PricingCalculator() {
  const [seats, setSeats] = useState(10);
  const [annual, setAnnual] = useState(true);
  const [total, setTotal] = useState<number | null>(null);
  const [pending, startTransition] = useTransition();

  function refreshQuote(nextSeats: number, nextAnnual: boolean) {
    setSeats(nextSeats);
    setAnnual(nextAnnual);
    startTransition(async () => {
      const quote = await calculateQuote(nextSeats, nextAnnual);
      setTotal(quote.monthlyTotal);
    });
  }

  return (
    <section aria-label="Enterprise quote estimator">
      <h2>Enterprise Quote</h2>
      <input
        aria-label="Seat count"
        type="number"
        value={seats}
        onChange={(e) => refreshQuote(Number(e.target.value), annual)}
      />
      <p>{pending ? "Calculating..." : total !== null ? `$${total}/mo` : "Select seats"}</p>
      <button type="button" onClick={() => refreshQuote(seats, !annual)}>
        Toggle Annual Billing
      </button>
    </section>
  );
}
