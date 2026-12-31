"use server";

export async function calculateQuote(seats: number, annual: boolean) {
  const safeSeats = Math.max(1, Math.min(500, Math.floor(seats || 1)));
  // Proprietary tier curve and margin logic stay strictly on the server
  const unitRate = safeSeats < 10 ? 29 : safeSeats < 50 ? 24 : 19;
  const annualDiscount = annual ? 0.82 : 1.0;
  const monthlyTotal = Math.round(safeSeats * unitRate * annualDiscount * 100) / 100;
  return { seats: safeSeats, annual, monthlyTotal };
}
