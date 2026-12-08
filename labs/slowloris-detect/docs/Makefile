slowloris-detect.pdf: slowloris-detect.tex header.tex
	pdflatex -jobname=slowloris-detect slowloris-detect
	pdflatex -jobname=slowloris-detect slowloris-detect

report.pdf: report.tex
	pdflatex -jobname=report report
	pdflatex -jobname=report report

clean:
	rm -fr auto
	rm -f *.aux *.log *.out *.toc
