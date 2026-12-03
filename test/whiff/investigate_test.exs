defmodule Whiff.InvestigateTest do
  use ExUnit.Case, async: false

  @moduletag :native

  @fixtures Path.expand("../fixtures", __DIR__)
  defp fixture(name), do: Path.join(@fixtures, name)

  test "investigate adds a section for benign and injection fixtures" do
    assert {:ok, benign} =
             Whiff.extract(fixture("investigate_benign.txt"),
               hashes: :none,
               investigate: [:prompt_injection]
             )

    assert benign["investigation"]["status"] == "no_findings"
    assert benign["investigation"]["findings"] in [nil, []]

    assert {:ok, override} =
             Whiff.extract(fixture("investigate_override.txt"),
               hashes: :none,
               investigate: [:prompt_injection]
             )

    assert override["investigation"]["status"] == "findings_detected"
    assert Enum.any?(override["investigation"]["findings"], &(&1["kind"] == "instruction_override"))

    assert {:ok, tags} =
             Whiff.extract(fixture("investigate_tags.txt"),
               hashes: :none,
               investigate: [:prompt_injection]
             )

    assert tags["investigation"]["status"] == "findings_detected"
    assert Enum.any?(tags["investigation"]["findings"], &(&1["kind"] == "unicode_tag_text"))
  end

  test "investigate reports validate against the schema" do
    schema =
      Path.expand("../../priv/schemas/whiff-1.schema.json", __DIR__)
      |> File.read!()
      |> Jason.decode!()
      |> Map.put("$schema", "http://json-schema.org/draft-07/schema#")
      |> ExJsonSchema.Schema.resolve()

    assert {:ok, report} =
             Whiff.extract(fixture("investigate_override.txt"),
               hashes: :none,
               investigate: [:prompt_injection]
             )

    assert :ok = ExJsonSchema.Validator.validate(schema, report)
  end

  test "without investigate there is no investigation section" do
    assert {:ok, report} = Whiff.extract(fixture("investigate_override.txt"), hashes: :none)
    refute Map.has_key?(report, "investigation")
  end

  test "llm/2 rejects investigate" do
    assert {:error, %Whiff.Error{reason: :invalid_option, details: %{unknown: [:investigate]}}} =
             Whiff.llm(fixture("hello.txt"), investigate: [:prompt_injection], tokens: 100)
  end
end
