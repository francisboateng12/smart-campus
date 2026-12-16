<?php
declare(strict_types=1);

namespace SCMS\Services;

final class AcademicHelper
{
    /**
     * Computes university letter grade and 4.00 grade point from total score (0-100).
     * @return array{total: float, grade: string, point: float, remarks: string}
     */
    public static function calculateGrade(float $caScore, float $examScore): array
    {
        $ca = max(0.0, min(40.0, $caScore));
        $exam = max(0.0, min(60.0, $examScore));
        $total = round($ca + $exam, 2);

        if ($total >= 80.0) {
            return ['total' => $total, 'grade' => 'A', 'point' => 4.00, 'remarks' => 'First Class Honours'];
        }
        if ($total >= 75.0) {
            return ['total' => $total, 'grade' => 'B+', 'point' => 3.50, 'remarks' => 'Very Good'];
        }
        if ($total >= 70.0) {
            return ['total' => $total, 'grade' => 'B', 'point' => 3.00, 'remarks' => 'Good'];
        }
        if ($total >= 65.0) {
            return ['total' => $total, 'grade' => 'C+', 'point' => 2.50, 'remarks' => 'Fairly Good'];
        }
        if ($total >= 60.0) {
            return ['total' => $total, 'grade' => 'C', 'point' => 2.00, 'remarks' => 'Credit'];
        }
        if ($total >= 50.0) {
            return ['total' => $total, 'grade' => 'D', 'point' => 1.00, 'remarks' => 'Pass'];
        }
        return ['total' => $total, 'grade' => 'F', 'point' => 0.00, 'remarks' => 'Fail'];
    }
}
